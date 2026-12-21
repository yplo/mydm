// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Windows and Linux services across the fleet and their catalogues (contract §26.4, §52.3;
//! docs/design/linux-systemd-units.md). Read-only views over the inventory sections `services` and
//! `systemd_units`; hardening itself is ordinary policy (`windows.service@1`,
//! `linux.systemd_unit@1`, one setting per service).

use crate::AppState;
use axum::{
    extract::{Path, Query, State},
    Json,
};
use mdm_db::services as db;
use mdm_http::{check_len, ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use uuid::Uuid;

const FINDINGS: &[&str] = &["unquoted_path", "writable_binary", "writable_folder"];
const STARTUPS: &[&str] = &[
    "boot",
    "system",
    "automatic",
    "automatic_delayed",
    "manual",
    "disabled",
    "unknown",
];
const STATES: &[&str] = &[
    "running",
    "stopped",
    "start_pending",
    "stop_pending",
    "paused",
    "unknown",
];

const UNIT_FINDINGS: &[&str] = &["failed", "writable_unit", "writable_program"];
const UNIT_STATES: &[&str] = &["running", "stopped", "failed", "oneshot", "on_demand"];

/// `platform=` of the three endpoints; Windows when absent, as before Linux had services.
fn os_of(platform: Option<&str>) -> ApiResult<db::Os> {
    one_of("platform", platform, &["windows", "linux"])?;
    Ok(match platform {
        Some("linux") => db::Os::Linux,
        _ => db::Os::Windows,
    })
}

fn findings_of(os: db::Os) -> &'static [&'static str] {
    match os {
        db::Os::Windows => FINDINGS,
        db::Os::Linux => UNIT_FINDINGS,
    }
}

fn caller_groups() -> Option<Vec<Uuid>> {
    crate::rbac::PRINCIPAL
        .try_with(|p| p.device_groups.clone())
        .ok()
        .flatten()
}

fn one_of(field: &str, v: Option<&str>, allowed: &[&str]) -> ApiResult<()> {
    match v {
        Some(x) if !allowed.contains(&x) => Err(ApiError::BadRequest(format!(
            "`{field}` must be one of {}",
            allowed.join(", ")
        ))),
        _ => Ok(()),
    }
}

#[derive(Deserialize)]
pub struct FleetQuery {
    /// `windows` (default) or `linux`.
    #[serde(default)]
    platform: Option<String>,
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    finding: Option<String>,
    #[serde(default)]
    offset: Option<i64>,
    #[serde(default)]
    limit: Option<i64>,
}

/// One service across the fleet in the shape of contract §26.4 (`startup`, `state` and `findings`
/// as value -> count, `managed_by`), with the flat counts beside it.
#[derive(Serialize)]
pub struct FleetItem {
    #[serde(flatten)]
    counts: db::FleetService,
    startup: BTreeMap<&'static str, i64>,
    state: BTreeMap<&'static str, i64>,
    findings: BTreeMap<&'static str, i64>,
    managed_by: Vec<ManagedBy>,
    /// The device groups whose devices have it, most devices first (additive, 7 Dec 2026).
    groups: Vec<db::GroupCount>,
}

#[derive(Serialize, Clone)]
pub struct ManagedBy {
    policy_id: Uuid,
    name: String,
}

#[derive(Serialize)]
pub struct Fleet {
    total: i64,
    offset: i64,
    items: Vec<FleetItem>,
    /// Fleet totals for the console's Services tile (added after §26.4's first shape; additive).
    summary: db::Summary,
}

/// `GET /api/v1/services?platform=&q=&finding=&offset=&limit=`: services seen on the fleet's Windows
/// PCs (or Linux devices), with how many devices have each start type and state, and the
/// privilege-escalation findings.
pub async fn fleet(
    State(st): State<AppState>,
    Query(q): Query<FleetQuery>,
) -> ApiResult<Json<Fleet>> {
    check_len("q", q.q.as_deref(), 200)?;
    let os = os_of(q.platform.as_deref())?;
    one_of("finding", q.finding.as_deref(), findings_of(os))?;
    let offset = q.offset.unwrap_or(0).max(0);
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let groups = caller_groups();
    let q_text = q.q.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let (total, items) = db::fleet(
        &st.pool,
        st.tenant_id,
        os,
        groups.as_deref(),
        q_text,
        q.finding.as_deref(),
        offset,
        limit,
    )
    .await?;
    let summary = db::summary(&st.pool, st.tenant_id, os, groups.as_deref()).await?;
    let managed = managed_by(&st, os, groups.as_deref()).await?;
    let keys: Vec<String> = items.iter().map(|c| c.name.to_lowercase()).collect();
    let mut in_groups: HashMap<String, Vec<db::GroupCount>> = HashMap::new();
    for g in db::groups_with(
        &st.pool,
        st.tenant_id,
        os,
        groups.as_deref(),
        &keys,
        q.finding.as_deref(),
    )
    .await?
    {
        in_groups.entry(g.key.clone()).or_default().push(g);
    }
    let items = items
        .into_iter()
        .map(|c| {
            let by = managed
                .get(&c.name.to_lowercase())
                .cloned()
                .unwrap_or_default();
            let mut startup = BTreeMap::from([
                ("automatic", c.automatic),
                ("manual", c.manual),
                ("disabled", c.disabled),
                ("other", c.other_startup),
            ]);
            let mut state = BTreeMap::from([("running", c.running), ("stopped", c.stopped)]);
            if os == db::Os::Linux {
                startup.insert("masked", c.masked);
                state.insert("failed", c.failed);
            }
            FleetItem {
                startup,
                state,
                findings: BTreeMap::from([
                    ("unquoted_path", c.unquoted_path),
                    ("writable", c.writable),
                ]),
                managed_by: by,
                groups: in_groups.remove(&c.name.to_lowercase()).unwrap_or_default(),
                counts: c,
            }
        })
        .collect();
    Ok(Json(Fleet {
        total,
        offset,
        items,
        summary,
    }))
}

#[derive(Deserialize)]
pub struct DevicesQuery {
    /// `windows` (default) or `linux`.
    #[serde(default)]
    platform: Option<String>,
    #[serde(default)]
    startup: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    finding: Option<String>,
}

/// `GET /api/v1/services/{name}/devices?platform=&startup=&state=&finding=`: devices that have a
/// service.
pub async fn devices(
    State(st): State<AppState>,
    Path(name): Path<String>,
    Query(q): Query<DevicesQuery>,
) -> ApiResult<Json<Vec<db::DeviceService>>> {
    check_len("name", Some(&name), 256)?;
    let os = os_of(q.platform.as_deref())?;
    match os {
        db::Os::Windows => {
            one_of("startup", q.startup.as_deref(), STARTUPS)?;
            one_of("state", q.state.as_deref(), STATES)?;
        }
        // systemd has more words for the start at boot than MyDM lists, and gains new ones.
        db::Os::Linux => {
            check_len("startup", q.startup.as_deref(), 40)?;
            one_of("state", q.state.as_deref(), UNIT_STATES)?;
        }
    }
    one_of("finding", q.finding.as_deref(), findings_of(os))?;
    let groups = caller_groups();
    Ok(Json(
        db::devices_with(
            &st.pool,
            st.tenant_id,
            os,
            groups.as_deref(),
            &name,
            q.startup.as_deref(),
            q.state.as_deref(),
            q.finding.as_deref(),
        )
        .await?,
    ))
}

#[derive(Deserialize)]
pub struct CatalogQuery {
    /// `windows` (default) or `linux`.
    #[serde(default)]
    platform: Option<String>,
}

/// `GET /api/v1/service-catalog?platform=`: the embedded catalogue (what each known service does,
/// what breaks when it is off, which can't be turned off), for the console's service editor.
pub async fn catalog(
    Query(q): Query<CatalogQuery>,
) -> ApiResult<Json<&'static mdm_core::services::Catalog>> {
    Ok(Json(match os_of(q.platform.as_deref())? {
        db::Os::Windows => mdm_core::services::catalog(),
        db::Os::Linux => mdm_core::systemd_units::catalog(),
    }))
}

/// Service name (lower case) -> the assigned policies that carry a setting for it (the setting
/// id is the service name, contract §26.1, §52.1).
async fn managed_by(
    st: &AppState,
    os: db::Os,
    groups: Option<&[Uuid]>,
) -> ApiResult<HashMap<String, Vec<ManagedBy>>> {
    let mut out: HashMap<String, Vec<ManagedBy>> = HashMap::new();
    let prefix = format!("{}@", os.setting());
    for (policy_id, name, envelope) in db::assigned_policies(&st.pool, st.tenant_id, groups).await?
    {
        let Ok(v) = crate::app_updates::payload_of(&envelope) else {
            continue;
        };
        for s in v
            .settings
            .iter()
            .filter(|s| s.setting_type.starts_with(&prefix))
        {
            let list = out.entry(s.id.to_lowercase()).or_default();
            if !list.iter().any(|m| m.policy_id == policy_id) {
                list.push(ManagedBy {
                    policy_id,
                    name: name.clone(),
                });
            }
        }
    }
    Ok(out)
}
