// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Compliance profiles in the admin API (PLAN.md, Compliance configuration; docs/contracts/v1.md
//! §20): XCCDF/OVAL import into a draft profile, the fleet summary and per-device results.
//!
//! Profiles themselves are published as the setting `desktop.compliance_profile@1` in a policy
//! (checked by `policy::validate_setting`), so signing, rings and rollback are the policy's.
//! Devices whose agent doesn't know compliance profiles are counted as "not reporting", never
//! as failing (AGENTS.md rule 5).

use crate::answers::Items;
use crate::AppState;
use axum::{
    extract::{Query, State},
    Json,
};
use mdm_core::compliance::scap::{import as scap_import, ImportError, ImportOptions};
use mdm_db::{audit, compliance as db};
use mdm_http::{check_len, ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// Largest XCCDF or OVAL document (each).
const MAX_DOC: usize = 64 << 20;
/// Body limit of the import route (two documents plus JSON escaping).
pub const MAX_IMPORT_BODY: usize = 140 << 20;

fn caller_groups() -> Option<Vec<Uuid>> {
    crate::rbac::PRINCIPAL
        .try_with(|p| p.device_groups.clone())
        .ok()
        .flatten()
}

#[derive(Deserialize)]
pub struct ImportBody {
    /// XCCDF benchmark, or a SCAP source data stream holding XCCDF and OVAL.
    xccdf: String,
    /// OVAL definitions, when separate from the XCCDF.
    #[serde(default)]
    oval: Option<String>,
    /// XCCDF profile to select rules with (e.g. CIS Level 1).
    #[serde(default)]
    xccdf_profile: Option<String>,
    /// ID and name of the draft profile (default from the benchmark).
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Serialize)]
pub struct ImportedProfile {
    /// The profile to put in a `desktop.compliance_profile@1` setting.
    profile: mdm_core::compliance::Profile,
    /// Rules that couldn't be converted, with the reason.
    manual_review: Vec<mdm_core::compliance::scap::ManualReview>,
    sha256: String,
}

/// `POST /api/v1/compliance/import`: converts XCCDF/OVAL into a draft `compliance_profile@1`
/// (version 1, no remediations) and lists the rules that need manual review. Nothing is stored:
/// the admin edits the draft and publishes it in a policy.
pub async fn import(
    State(st): State<AppState>,
    Json(b): Json<ImportBody>,
) -> ApiResult<Json<ImportedProfile>> {
    if b.xccdf.len() > MAX_DOC || b.oval.as_ref().is_some_and(|o| o.len() > MAX_DOC) {
        return Err(ApiError::BadRequest(
            "each document is at most 64 MiB".into(),
        ));
    }
    if let Some(p) = &b.xccdf_profile {
        check_len("xccdf_profile", Some(p), 500)?;
    }
    if let Some(id) = &b.id {
        check_len("id", Some(id), 200)?;
    }
    if let Some(n) = &b.name {
        check_len("name", Some(n), 200)?;
    }
    let opts = ImportOptions {
        profile: b.xccdf_profile.clone(),
        max_bytes: MAX_DOC,
    };
    let imported = scap_import(&b.xccdf, b.oval.as_deref(), &opts).map_err(|e| match e {
        ImportError::TooLarge(_)
        | ImportError::Xml(_)
        | ImportError::NoBenchmark
        | ImportError::UnknownProfile(_) => ApiError::BadRequest(e.to_string()),
    })?;
    let mut h = Sha256::new();
    h.update(b.xccdf.as_bytes());
    if let Some(o) = &b.oval {
        h.update(b"\n");
        h.update(o.as_bytes());
    }
    let sha = hex::encode(h.finalize());
    let title = imported.benchmark.title.clone();
    let id = b.id.clone().unwrap_or_else(|| {
        let slug: String = title
            .to_lowercase()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect();
        let slug = slug
            .split('-')
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join("-");
        if slug.is_empty() {
            "imported-profile".into()
        } else {
            slug.chars().take(200).collect()
        }
    });
    let name = b.name.clone().unwrap_or_else(|| {
        if title.is_empty() {
            "Imported profile".into()
        } else {
            title.chars().take(200).collect()
        }
    });
    let converted = imported.rules.len();
    let manual = imported.manual_review.clone();
    let benchmark = imported.benchmark.clone();
    let profile = imported.into_profile(&id, 1, &name);
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "compliance.imported",
        &format!("compliance_profile:{id}"),
        json!({"benchmark": benchmark.title, "version": benchmark.version,
               "xccdf_profile": b.xccdf_profile, "converted": converted,
               "manual_review": manual.len(), "sha256": sha}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(ImportedProfile {
        profile,
        manual_review: manual,
        sha256: sha,
    }))
}

#[derive(Deserialize)]
pub struct SummaryQuery {
    #[serde(default)]
    group_id: Option<Uuid>,
}

#[derive(Serialize)]
pub struct PlatformCount {
    platform: String,
    devices: i64,
}

#[derive(Serialize)]
pub struct ComplianceSummary {
    profiles: Vec<db::ProfileSummary>,
    /// Devices that report no compliance results; they never count as failing.
    not_reporting: Vec<PlatformCount>,
}

/// `GET /api/v1/compliance/summary`: rate per profile and platform, plus the devices that
/// report no compliance result (older agents or no profile assigned).
pub async fn summary(
    State(st): State<AppState>,
    Query(q): Query<SummaryQuery>,
) -> ApiResult<Json<ComplianceSummary>> {
    let groups = caller_groups();
    let profiles = db::summary(&st.pool, st.tenant_id, groups.as_deref(), q.group_id).await?;
    let not_reporting = db::not_reporting(&st.pool, st.tenant_id, groups.as_deref(), q.group_id)
        .await?
        .into_iter()
        .map(|(platform, devices)| PlatformCount { platform, devices })
        .collect();
    Ok(Json(ComplianceSummary {
        profiles,
        not_reporting,
    }))
}

#[derive(Deserialize)]
pub struct ResultsQuery {
    #[serde(default)]
    device_id: Option<Uuid>,
    #[serde(default)]
    setting_id: Option<String>,
    #[serde(default)]
    profile_id: Option<String>,
    /// Device state: `compliant`, `non_compliant`, `unknown`.
    #[serde(default)]
    state: Option<String>,
    /// Rule outcome filter for the per-rule list (`fail`, `pass`, …).
    #[serde(default)]
    outcome: Option<String>,
    /// Devices of one platform (`windows`, `linux`, `freebsd`, `android`); added 17 Dec 2026.
    #[serde(default)]
    platform: Option<String>,
    #[serde(default)]
    limit: Option<i64>,
}

/// Platforms a compliance result can come from.
const RESULT_PLATFORMS: &[&str] = &["windows", "linux", "freebsd", "android"];

#[derive(Serialize)]
pub struct ComplianceResults {
    items: Vec<db::DeviceCompliance>,
    /// Each rule's result, when the query names a device and its setting; null otherwise.
    rules: Option<Vec<db::RuleResultRow>>,
    /// How many results match without `limit`, when the query names no device (added 17 Dec
    /// 2026): the number on the Compliance page that opened this list.
    total: Option<i64>,
}

/// `GET /api/v1/compliance/results`: latest result per device and profile; with `device_id` and
/// `setting_id` also every rule's result (optionally one `outcome`).
pub async fn results(
    State(st): State<AppState>,
    Query(q): Query<ResultsQuery>,
) -> ApiResult<Json<ComplianceResults>> {
    for (name, v, max) in [
        ("setting_id", &q.setting_id, 128),
        ("profile_id", &q.profile_id, 200),
        ("state", &q.state, 32),
        ("outcome", &q.outcome, 32),
    ] {
        check_len(name, v.as_deref(), max)?;
    }
    let platform = crate::handlers::one_of("platform", q.platform.as_deref(), RESULT_PLATFORMS)?;
    let groups = caller_groups();
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);
    let filter = db::ResultsFilter {
        device_id: q.device_id,
        profile_id: q.profile_id.as_deref(),
        state: q.state.as_deref(),
        platform,
        every_setting: q.setting_id.is_some(),
    };
    let items = db::devices(&st.pool, st.tenant_id, groups.as_deref(), filter, limit).await?;
    let total = match q.device_id {
        Some(_) => None,
        None => Some(db::count_devices(&st.pool, st.tenant_id, groups.as_deref(), filter).await?),
    };
    let mut rules = None;
    if let (Some(device_id), Some(setting_id)) = (q.device_id, &q.setting_id) {
        // In scope only when the device's own summary row came back through the scoped query.
        if items
            .iter()
            .any(|i| i.device_id == device_id && &i.setting_id == setting_id)
        {
            rules = Some(
                db::rules(
                    &st.pool,
                    st.tenant_id,
                    device_id,
                    setting_id,
                    q.outcome.as_deref(),
                )
                .await?,
            );
        }
    }
    Ok(Json(ComplianceResults {
        items,
        rules,
        total,
    }))
}

#[derive(Deserialize)]
pub struct HistoryQuery {
    device_id: Uuid,
    profile_id: String,
    /// At most this many entries, newest first (default 20, at most 200).
    #[serde(default)]
    limit: Option<i64>,
}

/// `GET /api/v1/compliance/history`: one profile's results on one device over time, newest first.
/// An entry is written when a result changes, so equal tests in between aren't listed.
pub async fn history(
    State(st): State<AppState>,
    Query(q): Query<HistoryQuery>,
) -> ApiResult<Json<Items<db::HistoryEntry>>> {
    check_len("profile_id", Some(&q.profile_id), 200)?;
    let device = mdm_db::devices::get(&st.pool, st.tenant_id, q.device_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    // A device outside the caller's groups is not there for them.
    if let Some(groups) = caller_groups() {
        if !device.device_group_id.is_some_and(|g| groups.contains(&g)) {
            return Err(ApiError::NotFound);
        }
    }
    let limit = q.limit.unwrap_or(20).clamp(1, 200);
    let items = db::history(&st.pool, st.tenant_id, q.device_id, &q.profile_id, limit).await?;
    Ok(Json(Items { items }))
}

#[derive(Deserialize)]
pub struct FailingQuery {
    /// One profile; all profiles when absent.
    #[serde(default)]
    profile_id: Option<String>,
    /// Devices of one group.
    #[serde(default)]
    group_id: Option<Uuid>,
    /// Devices of one platform (`windows`, `linux`, `freebsd`, `android`).
    #[serde(default)]
    platform: Option<String>,
    #[serde(default)]
    limit: Option<i64>,
}

impl FailingQuery {
    fn scope(&self) -> ApiResult<db::FailingScope<'_>> {
        check_len("profile_id", self.profile_id.as_deref(), 200)?;
        check_len("platform", self.platform.as_deref(), 32)?;
        Ok(db::FailingScope {
            profile_id: self.profile_id.as_deref().filter(|p| !p.is_empty()),
            group_id: self.group_id,
            platform: self.platform.as_deref().filter(|p| !p.is_empty()),
        })
    }
}

#[derive(Serialize)]
pub struct FailingRules {
    /// Rules failing on the most devices first.
    items: Vec<db::FailingRule>,
    /// Devices in the same group and platform that report no compliance results at all; they
    /// never count as failing (AGENTS.md rule 5).
    not_reporting: Vec<PlatformCount>,
}

/// Devices with no compliance result, by platform, in the query's group and platform.
async fn not_reporting_in(
    st: &AppState,
    groups: Option<&[Uuid]>,
    scope: &db::FailingScope<'_>,
) -> ApiResult<Vec<PlatformCount>> {
    Ok(
        db::not_reporting(&st.pool, st.tenant_id, groups, scope.group_id)
            .await?
            .into_iter()
            .filter(|(p, _)| scope.platform.is_none_or(|want| want == p))
            .map(|(platform, devices)| PlatformCount { platform, devices })
            .collect(),
    )
}

/// `GET /api/v1/compliance/failing-rules`: rules failing on the most devices, optionally for one
/// profile, group or platform, with the devices that report nothing.
pub async fn failing_rules(
    State(st): State<AppState>,
    Query(q): Query<FailingQuery>,
) -> ApiResult<Json<FailingRules>> {
    let scope = q.scope()?;
    let groups = caller_groups();
    let items = db::failing_rules(
        &st.pool,
        st.tenant_id,
        groups.as_deref(),
        scope,
        q.limit.unwrap_or(20).clamp(1, 1000),
    )
    .await?;
    let not_reporting = not_reporting_in(&st, groups.as_deref(), &scope).await?;
    Ok(Json(FailingRules {
        items,
        not_reporting,
    }))
}

#[derive(Deserialize)]
pub struct FailingDevicesQuery {
    rule_id: String,
    #[serde(default)]
    profile_id: Option<String>,
    #[serde(default)]
    group_id: Option<Uuid>,
    #[serde(default)]
    platform: Option<String>,
    #[serde(default)]
    limit: Option<i64>,
}

/// `GET /api/v1/compliance/failing-rules/devices?rule_id=`: the devices whose latest result of
/// a rule is `fail`, with the value each found, in the same scope as the report.
pub async fn failing_devices(
    State(st): State<AppState>,
    Query(q): Query<FailingDevicesQuery>,
) -> ApiResult<Json<Items<db::FailingDevice>>> {
    check_len("rule_id", Some(&q.rule_id), 300)?;
    let fq = FailingQuery {
        profile_id: q.profile_id.clone(),
        group_id: q.group_id,
        platform: q.platform.clone(),
        limit: q.limit,
    };
    let scope = fq.scope()?;
    let groups = caller_groups();
    let items = db::failing_devices(
        &st.pool,
        st.tenant_id,
        groups.as_deref(),
        scope,
        &q.rule_id,
        q.limit.unwrap_or(200).clamp(1, 5000),
    )
    .await?;
    Ok(Json(Items { items }))
}
