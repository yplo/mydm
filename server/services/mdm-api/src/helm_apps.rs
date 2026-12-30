// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Helm apps on a device's cluster (docs/design/helm-and-container-updates.md, "Helm apps"):
//! which of them have an update, and **Manage**, which puts one into a policy as
//! `linux.helm_release@1`.
//!
//! - Manage takes the chart version that runs now, so publishing the policy changes nothing.
//!   Rollouts move it to approved versions, like any tracked app.
//! - A cluster doesn't say which repository an app came from. A tracked chart of the same name is
//!   offered, with its address and whose copy it is, and the admin's choice in Manage settles it.

use crate::app_family::{self, WhoseCopy};
use crate::{effective, AppState};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use mdm_core::containers::HelmApp;
use mdm_core::helm_release::{compare, program, Release, TYPE_NAME};
use mdm_core::platform::Platform;
use mdm_core::policy::Setting;
use mdm_db::{app_updates, audit, devices};
use mdm_feeds::FeedKind;
use mdm_http::{ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::cmp::Ordering;
use uuid::Uuid;

const SETTING: &str = "linux.helm_release@1";

/// A tracked chart that may be where a Helm app came from.
#[derive(Serialize)]
pub struct ChartSource {
    pub source_id: Uuid,
    pub feed_name: String,
    /// The repository and chart in full.
    pub address: Option<String>,
    pub copy: Option<WhoseCopy>,
    /// The newest version the repository lists.
    pub newest_version: Option<String>,
    /// The app in that chart (`19.7.0`).
    pub newest_app_version: Option<String>,
    pub approved_version: Option<String>,
    /// Whether the newest version is newer than the one on the device.
    pub update_available: bool,
}

/// The publisher's own chart, where MyDM knows it: what **Track** uses.
#[derive(Serialize)]
pub struct OfficialChart {
    pub repository: String,
    pub chart: String,
}

#[derive(Serialize)]
pub struct DeviceHelmApp {
    pub cluster: String,
    pub namespace: String,
    pub name: String,
    pub chart: Option<String>,
    pub version: Option<String>,
    pub status: Option<String>,
    /// Tracked charts of this name.
    pub sources: Vec<ChartSource>,
    pub official: Option<OfficialChart>,
    /// The setting of the device's policies that updates it.
    pub managed_by: Option<String>,
}

#[derive(Serialize)]
pub struct DeviceHelmApps {
    /// Whether the device's agent can update Helm apps.
    pub can_manage: bool,
    pub items: Vec<DeviceHelmApp>,
}

pub(crate) async fn device(st: &AppState, id: Uuid) -> ApiResult<devices::Device> {
    let d = devices::get(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if let Some(groups) = crate::rbac::scope() {
        if !d.device_group_id.is_some_and(|g| groups.contains(&g)) {
            return Err(ApiError::NotFound);
        }
    }
    Ok(d)
}

pub(crate) async fn section(st: &AppState, device: Uuid, name: &str) -> ApiResult<Option<Value>> {
    Ok(sqlx::query_scalar(
        "SELECT i.data FROM device_inventory i JOIN devices d ON d.id = i.device_id
          WHERE d.tenant_id = $1 AND i.device_id = $2 AND i.section = $3",
    )
    .bind(st.tenant_id)
    .bind(device)
    .bind(name)
    .fetch_optional(&st.pool)
    .await?)
}

async fn apps_on(st: &AppState, device: Uuid) -> ApiResult<Vec<HelmApp>> {
    Ok(section(st, device, "containers")
        .await?
        // Only the apps: a cluster or engine entry this server can't read must not hide them.
        .and_then(|mut v| serde_json::from_value::<Vec<HelmApp>>(v["apps"].take()).ok())
        .unwrap_or_default())
}

async fn can_manage(st: &AppState, device: Uuid) -> ApiResult<bool> {
    Ok(section(st, device, "mdm")
        .await?
        .and_then(|v| {
            let types = v["setting_types"].as_array()?;
            Some(types.iter().any(|t| t == SETTING))
        })
        .unwrap_or(false))
}

/// `GET /api/v1/devices/{id}/helm-apps`: the Helm apps of the device's clusters, with the tracked
/// charts they can be updated from.
pub async fn list(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<DeviceHelmApps>> {
    let d = device(&st, id).await?;
    let charts: Vec<app_updates::Source> = app_updates::sources(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .filter(|s| FeedKind::parse(&s.feed_kind) == FeedKind::Helm)
        .collect();
    let settings = effective::group_settings(&st, d.device_group_id, Platform::Linux).await?;
    let mut items = vec![];
    for a in apps_on(&st, id).await? {
        let mut sources = vec![];
        let chart = a.chart.clone().unwrap_or_default();
        for s in charts.iter().filter(|s| s.package_id == chart) {
            let newest = app_updates::upstream_versions(&st.pool, st.tenant_id, s.id)
                .await?
                .into_iter()
                .filter(|v| v.listed && !matches!(v.status.as_str(), "rejected" | "withdrawn"))
                .max_by(|x, y| compare(&x.version, &y.version).unwrap_or(Ordering::Equal));
            let address = app_family::form_address(FeedKind::Helm, &s.feed_url, &s.package_id);
            sources.push(ChartSource {
                source_id: s.id,
                feed_name: s.feed_name.clone(),
                copy: address
                    .as_deref()
                    .and_then(|x| app_family::copy_of(FeedKind::Helm, x)),
                address,
                update_available: newest.as_ref().is_some_and(|n| {
                    a.version
                        .as_deref()
                        .and_then(|have| compare(have, &n.version))
                        == Some(Ordering::Less)
                }),
                newest_app_version: newest.as_ref().and_then(|n| {
                    let v = &n.resolved.as_ref()?["chart"]["app_version"];
                    v.as_str().map(str::to_string)
                }),
                newest_version: newest.map(|n| n.version),
                approved_version: s.approved_version.clone(),
            });
        }
        // The publisher's own first.
        sources.sort_by_key(|s| s.copy != Some(WhoseCopy::Official));
        let managed_by = settings
            .iter()
            .filter(|s| s.type_name() == TYPE_NAME)
            .find(|s| {
                Release::of(&s.value).is_ok_and(|r| {
                    r.name == a.name
                        && r.namespace == a.namespace
                        && r.cluster.as_deref().is_none_or(|c| c == a.cluster)
                })
            })
            .map(|s| s.id.clone());
        items.push(DeviceHelmApp {
            official: app_family::official_chart(&chart)
                .map(|(repository, chart)| OfficialChart { repository, chart }),
            cluster: a.cluster,
            namespace: a.namespace,
            name: a.name,
            chart: a.chart,
            version: a.version,
            status: a.status,
            sources,
            managed_by,
        });
    }
    Ok(Json(DeviceHelmApps {
        can_manage: can_manage(&st, id).await?,
        items,
    }))
}

#[derive(Deserialize)]
pub struct Manage {
    cluster: String,
    namespace: String,
    name: String,
    /// The tracked chart its updates come from.
    source_id: Uuid,
    policy_id: Uuid,
    /// Pods with this label hold an update while they run.
    #[serde(default)]
    wait_for_pods: Option<String>,
    #[serde(default)]
    timeout_minutes: Option<u32>,
    /// Devices use their own Helm, so the setting needn't wait for MyDM's.
    #[serde(default)]
    use_device_helm: bool,
}

/// A Helm app put into a policy, published as `version`.
#[derive(Serialize)]
pub struct Managed {
    pub policy_id: Uuid,
    pub version: i64,
    pub setting_id: String,
    /// The chart version it stays on until an approved one is rolled out.
    pub chart_version: String,
}

/// `POST /api/v1/devices/{id}/helm-apps/manage`: publish the policy's next version with the Helm
/// app in it, on the chart version it runs now.
pub async fn manage(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<Manage>,
) -> ApiResult<(StatusCode, Json<Managed>)> {
    device(&st, id).await?;
    if !can_manage(&st, id).await? {
        return Err(ApiError::Conflict(
            "this device's agent can't update Helm apps yet: update the agent first".into(),
        ));
    }
    let app = apps_on(&st, id)
        .await?
        .into_iter()
        .find(|a| a.cluster == b.cluster && a.namespace == b.namespace && a.name == b.name)
        .ok_or(ApiError::NotFound)?;
    let (Some(chart), Some(version)) = (app.chart, app.version) else {
        return Err(ApiError::Conflict(
            "the device doesn't say which chart version this app runs".into(),
        ));
    };
    let src = app_updates::source(&st.pool, st.tenant_id, b.source_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if FeedKind::parse(&src.feed_kind) != FeedKind::Helm || src.package_id != chart {
        return Err(ApiError::BadRequest(format!(
            "`source_id` is not the tracked chart {chart}"
        )));
    }
    let mut value = json!({"cluster": b.cluster, "namespace": b.namespace, "name": b.name,
        "chart": chart, "version": version, "mdm": {"app_id": src.app_id}});
    if let Some(l) = b.wait_for_pods.filter(|l| !l.trim().is_empty()) {
        value["wait_for_pods"] = json!(l.trim());
    }
    if let Some(t) = b.timeout_minutes {
        value["timeout_minutes"] = json!(t);
    }
    if b.use_device_helm {
        value["use_device_helm"] = json!(true);
    }
    Release::of(&value).map_err(ApiError::BadRequest)?;
    let setting_id = format!("helm-{}-{}", b.namespace, b.name);

    mdm_db::policies::get(&st.pool, st.tenant_id, b.policy_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let mut tx = st.pool.begin().await?;
    let latest = mdm_db::policies::versions(&st.pool, st.tenant_id, b.policy_id)
        .await?
        .into_iter()
        .next();
    let mut settings = match latest {
        Some(v) => crate::app_updates::payload_of(&v.envelope)?.settings,
        None => vec![],
    };
    let same = |s: &Setting| {
        s.type_name() == TYPE_NAME
            && s.value["name"] == value["name"]
            && s.value["namespace"] == value["namespace"]
    };
    if settings.iter().any(same) {
        return Err(ApiError::Conflict(
            "this policy already manages this Helm app".into(),
        ));
    }
    settings.push(Setting {
        setting_type: SETTING.into(),
        id: setting_id.clone(),
        platforms: vec![Platform::Linux],
        scope: Default::default(),
        value,
    });
    let actor = crate::rbac::actor();
    let published =
        crate::policy::sign_policy_version(&st, &mut tx, b.policy_id, settings, &actor).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "helm_app.managed",
        &format!("device:{id}"),
        json!({"policy_id": b.policy_id, "version": published.version, "setting_id": setting_id,
               "app_source": src.id, "chart": chart, "chart_version": version}),
    )
    .await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(Managed {
            policy_id: b.policy_id,
            version: published.version,
            setting_id,
            chart_version: version,
        }),
    ))
}

/// Name the Helm program in every `linux.helm_release@1` setting once staging has brought it
/// (`mdm-staging` `helm_program.rs`). Always overwritten, never taken from the request. Until it is
/// here such a setting isn't published, unless it says `use_device_helm`: a device without a Helm
/// of its own would only fail it, and nothing puts Helm into an already published version.
/// Returns the problems that stop a publish.
pub async fn stamp(st: &AppState, settings: &mut [Setting]) -> ApiResult<Vec<String>> {
    if !settings.iter().any(|s| s.type_name() == TYPE_NAME) {
        return Ok(vec![]);
    }
    let p = program();
    let mut files = vec![];
    for f in &p.files {
        if mdm_db::apps::blob(&st.pool, st.tenant_id, &f.sha256)
            .await?
            .is_some()
        {
            files.push(json!({"arch": f.arch, "sha256": f.sha256, "size": f.size}));
        }
    }
    let held =
        (files.len() == p.files.len()).then(|| json!({"version": p.version, "files": files}));
    let mut problems = vec![];
    for s in settings.iter_mut().filter(|s| s.type_name() == TYPE_NAME) {
        let Some(o) = s.value.as_object_mut() else {
            continue;
        };
        match helm_for(o, held.as_ref()) {
            Ok(Some(h)) => {
                o.insert("helm".into(), h);
            }
            Ok(None) => {
                o.remove("helm");
            }
            Err(e) => problems.push(format!("{} `{}`: {e}", s.setting_type, s.id)),
        }
    }
    Ok(problems)
}

/// What a setting's `helm` becomes: MyDM's Helm once every file of it is in the content store,
/// nothing where the setting uses the device's own Helm, else a problem.
fn helm_for(
    setting: &serde_json::Map<String, Value>,
    held: Option<&Value>,
) -> Result<Option<Value>, String> {
    if setting.get("use_device_helm") == Some(&Value::Bool(true)) {
        return Ok(None);
    }
    held.cloned().map(Some).ok_or_else(|| {
        "staging hasn't downloaded Helm yet (it does within a few minutes of a chart being tracked); \
         publish again then, or turn on \"Use the device's own Helm\""
            .to_string()
    })
}

#[cfg(test)]
mod helm_program_tests {
    use super::helm_for;
    use serde_json::json;

    #[test]
    fn a_setting_waits_for_helm_unless_it_uses_the_devices_own() {
        let held = json!({"version": "v4.3.3", "files": [{"arch": "x86_64"}]});
        let plain = json!({"name": "runner"});
        let own = json!({"name": "runner", "use_device_helm": true});
        let o = |v: &serde_json::Value| v.as_object().unwrap().clone();
        // Not downloaded yet: refused, so no device gets a setting it can't carry out.
        assert!(helm_for(&o(&plain), None)
            .unwrap_err()
            .contains("hasn't downloaded Helm"));
        // The device's own Helm: nothing to wait for, and MyDM's never sent.
        assert_eq!(helm_for(&o(&own), None), Ok(None));
        assert_eq!(helm_for(&o(&own), Some(&held)), Ok(None));
        // Downloaded: named in the setting.
        assert_eq!(helm_for(&o(&plain), Some(&held)), Ok(Some(held.clone())));
        // A request can't choose another value to turn the wait off.
        assert!(helm_for(&o(&json!({"use_device_helm": "yes"})), None).is_err());
    }
}
