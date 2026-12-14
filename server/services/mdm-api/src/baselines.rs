// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Microsoft security baselines and compliance by framework (PLAN.md, "Compliance
//! configuration", Microsoft security baselines).
//!
//! - `POST /api/v1/compliance/baselines/import`: a Security Compliance Toolkit zip (or a zipped
//!   GPO backup) in the body becomes a policy template (`mdm_admx::gpo`) with its compliance
//!   profile. Nothing is stored: the console previews it and creates the policy the same way as
//!   **Start from a template**, so signing, rings and rollback are the policy's. Microsoft's files
//!   stay at the site; the zip's SHA-256 is audited.
//! - `GET /api/v1/compliance/frameworks[/{framework}]`: per framework and release the devices
//!   passing, failing and not reporting, the controls failing most, and per device each control
//!   with expected and found values (`mdm_db::compliance_refs`). Group scopes apply.

use crate::answers::Items;
use crate::AppState;
use axum::{
    body::Bytes,
    extract::{Path, Query, State},
    Json,
};
use mdm_admx::gpo;
use mdm_db::{audit, compliance_refs as refs};
use mdm_http::{check_len, ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// Body limit of the import route (an SCT zip is a few MB).
pub const MAX_IMPORT_BODY: usize = 128 << 20;

#[derive(Deserialize)]
pub struct ImportQuery {
    /// GPO names to include, comma-separated (default: all in the zip).
    #[serde(default)]
    gpos: Option<String>,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: Option<String>,
    /// e.g. "Windows 11 25H2" (default from the GPO names).
    #[serde(default)]
    release: Option<String>,
}

fn slug(s: &str) -> String {
    let s: String = s
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    s.split('-')
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join("-")
        .chars()
        .take(100)
        .collect()
}

#[derive(Serialize)]
pub struct InvalidSetting {
    setting_id: Value,
    error: String,
}

#[derive(Serialize)]
pub struct ImportedBaseline {
    /// Every GPO in the file.
    available: Vec<String>,
    /// The ones converted.
    gpos: Vec<String>,
    release: String,
    /// A policy template (`template_format` 1) with the settings and an audit profile.
    template: Value,
    rules: usize,
    enforced: usize,
    report_only: usize,
    enforced_unchecked: usize,
    /// What MyDM has no setting for, with the reason.
    skipped: Vec<mdm_admx::gpo::Skipped>,
    /// Settings that a publish would refuse.
    invalid: Vec<InvalidSetting>,
    sha256: String,
}

/// `POST /api/v1/compliance/baselines/import`: preview of the template an SCT zip turns into.
pub async fn import(
    State(st): State<AppState>,
    Query(q): Query<ImportQuery>,
    body: Bytes,
) -> ApiResult<Json<ImportedBaseline>> {
    for (n, v, max) in [
        ("gpos", &q.gpos, 4000),
        ("id", &q.id, 100),
        ("name", &q.name, 200),
        ("release", &q.release, 100),
    ] {
        check_len(n, v.as_deref(), max)?;
    }
    if body.is_empty() {
        return Err(ApiError::BadRequest(
            "send the baseline zip as the request body".into(),
        ));
    }
    let all = gpo::from_zip(&body).map_err(ApiError::BadRequest)?;
    let available: Vec<String> = all.iter().map(|g| g.name.clone()).collect();
    let chosen: Vec<gpo::Gpo> = match q.gpos.as_deref().filter(|s| !s.trim().is_empty()) {
        None => all.clone(),
        Some(list) => {
            let want: Vec<&str> = list.split(',').map(str::trim).collect();
            if let Some(missing) = want.iter().find(|w| !available.iter().any(|a| a == *w)) {
                return Err(ApiError::BadRequest(format!(
                    "no GPO named `{missing}` in the zip"
                )));
            }
            all.iter()
                .filter(|g| want.contains(&g.name.as_str()))
                .cloned()
                .collect()
        }
    };
    let release = q
        .release
        .clone()
        .filter(|r| !r.trim().is_empty())
        .unwrap_or_else(|| gpo::guess_release(&chosen));
    let id =
        q.id.clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("ms-baseline-{}", slug(&release)));
    if slug(&id) != id || id.is_empty() {
        return Err(ApiError::BadRequest(
            "id: lower-case letters, digits and dashes".into(),
        ));
    }
    let name = q
        .name
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("Microsoft security baseline: {release}"));
    let b = gpo::convert(
        &chosen,
        &gpo::Options {
            id: id.clone(),
            name,
            release: release.clone(),
        },
    )
    .map_err(ApiError::BadRequest)?;
    // Every setting must pass what a publish checks; report any that won't (a converter gap).
    let mut invalid = vec![];
    for s in b.template["settings"].as_array().into_iter().flatten() {
        match serde_json::from_value::<mdm_core::policy::Setting>(s.clone()) {
            Ok(setting) => {
                if let Err(e) = crate::policy::validate_setting(&setting) {
                    invalid.push(InvalidSetting {
                        setting_id: s["id"].clone(),
                        error: e,
                    });
                }
            }
            Err(e) => invalid.push(InvalidSetting {
                setting_id: s["id"].clone(),
                error: e.to_string(),
            }),
        }
    }
    let sha = hex::encode(Sha256::digest(&body));
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "compliance.baseline_imported",
        &format!("compliance_profile:{id}"),
        json!({"release": release, "gpos": b.gpos, "rules": b.rules, "enforced": b.enforced,
               "report_only": b.report_only, "skipped": b.skipped.len(), "sha256": sha}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(ImportedBaseline {
        available,
        gpos: b.gpos,
        release,
        template: b.template,
        rules: b.rules,
        enforced: b.enforced,
        report_only: b.report_only,
        enforced_unchecked: b.enforced_unchecked,
        skipped: b.skipped,
        invalid,
        sha256: sha,
    }))
}

/// `GET /api/v1/compliance/frameworks`: every framework release with devices passing, failing
/// and not reporting.
pub async fn frameworks(
    State(st): State<AppState>,
) -> ApiResult<Json<Items<refs::FrameworkSummary>>> {
    let groups = crate::rbac::scope();
    let items = refs::frameworks(&st.pool, st.tenant_id, groups.as_deref()).await?;
    Ok(Json(Items { items }))
}

#[derive(Deserialize)]
pub struct FrameworkQuery {
    #[serde(default)]
    release: Option<String>,
    #[serde(default)]
    device_id: Option<Uuid>,
    /// Only failing controls (default true).
    #[serde(default)]
    failing: Option<bool>,
    #[serde(default)]
    limit: Option<i64>,
}

/// Controls of a framework: for one device with `device_id`, else across the devices in scope.
#[derive(Serialize)]
#[serde(untagged)]
pub enum ControlsAnswer {
    Device {
        framework: String,
        device_id: Uuid,
        items: Vec<refs::DeviceControlRow>,
    },
    Fleet {
        framework: String,
        items: Vec<refs::ControlRow>,
    },
}

/// `GET /api/v1/compliance/frameworks/{framework}`: its controls across the fleet (failing on
/// the most devices first), or with `device_id` that device's result per control.
pub async fn framework(
    State(st): State<AppState>,
    Path(framework): Path<String>,
    Query(q): Query<FrameworkQuery>,
) -> ApiResult<Json<ControlsAnswer>> {
    check_len("framework", Some(&framework), 100)?;
    check_len("release", q.release.as_deref(), 300)?;
    let groups = crate::rbac::scope();
    let only_failing = q.failing.unwrap_or(true);
    if let Some(device_id) = q.device_id {
        let dev = mdm_db::devices::get(&st.pool, st.tenant_id, device_id)
            .await?
            .ok_or(ApiError::NotFound)?;
        if let Some(g) = &groups {
            if !dev.device_group_id.is_some_and(|d| g.contains(&d)) {
                return Err(ApiError::NotFound);
            }
        }
        let items = refs::device_controls(
            &st.pool,
            st.tenant_id,
            device_id,
            &framework,
            q.release.as_deref(),
            only_failing,
        )
        .await?;
        return Ok(Json(ControlsAnswer::Device {
            framework,
            device_id,
            items,
        }));
    }
    let limit = q.limit.unwrap_or(500).clamp(1, 5000);
    let items = refs::controls(
        &st.pool,
        st.tenant_id,
        groups.as_deref(),
        &framework,
        q.release.as_deref(),
        only_failing,
        limit,
    )
    .await?;
    Ok(Json(ControlsAnswer::Fleet { framework, items }))
}
