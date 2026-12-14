// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `GET /api/v1/setting-types/support`: which setting types devices can't carry out (PLAN.md
//! "Windows 7, 8 and 8.1 agent").
//!
//! Agents from this change on list the setting types they can apply on their device in the `mdm`
//! inventory section (`setting_types`, plus `os_build` on Windows). A Windows 7 agent leaves out
//! what needs Windows 10, an older agent version leaves out types newer than it. For each setting
//! schema this counts the devices of its platforms (`x-platforms`) that report a list without it,
//! so the policy editor can warn about, or hide, settings those devices would only report
//! `unsupported`. Devices whose agent doesn't send the list (older agents, Android) are "not
//! reporting" and never counted as unable (AGENTS.md rule 5).
//!
//! Needs `device.view`; a caller limited to some device groups sees only their devices.

use crate::{policy::SETTING_SCHEMAS, AppState};
use axum::extract::{Query, State};
use axum::Json;
use mdm_http::{ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;
use uuid::Uuid;

#[derive(Deserialize, Default)]
pub struct SupportQuery {
    #[serde(default)]
    group_id: Option<Uuid>,
}

/// Platforms each setting type is for (`x-platforms`; empty = every platform).
pub(crate) fn platforms() -> &'static BTreeMap<String, Vec<String>> {
    static P: OnceLock<BTreeMap<String, Vec<String>>> = OnceLock::new();
    P.get_or_init(|| {
        SETTING_SCHEMAS
            .iter()
            .filter_map(|(t, text)| {
                let v: Value = serde_json::from_str(text).ok()?;
                let p = v["x-platforms"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|s| s.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                Some((t.to_string(), p))
            })
            .collect()
    })
}

/// One reporting device.
pub struct Reported {
    pub id: Uuid,
    pub hostname: Option<String>,
    pub platform: String,
    pub os_version: Option<String>,
    pub types: BTreeSet<String>,
}

/// A device that can't run a setting type, as an example.
#[derive(Serialize)]
pub struct Example {
    pub id: Uuid,
    pub hostname: Option<String>,
    pub os_version: Option<String>,
}

/// One setting type: how many devices of its platforms report, and how many of them can't run it.
#[derive(Serialize)]
pub struct TypeSupport {
    #[serde(rename = "type")]
    pub setting_type: String,
    pub reporting: usize,
    pub unsupported: usize,
    /// A few names for the console's hint; the device list has the rest.
    pub examples: Vec<Example>,
}

/// Answer of `GET /api/v1/setting-types/support`.
#[derive(Serialize)]
pub struct SupportAnswer {
    /// Devices in scope.
    pub devices: usize,
    /// Of them, the devices that report their setting types.
    pub reporting: usize,
    pub items: Vec<TypeSupport>,
}

/// Count, per setting type, the reporting devices of its platforms that can't run it.
pub fn summarise(devices: usize, reported: &[Reported]) -> SupportAnswer {
    let mut items = vec![];
    for (t, plats) in platforms() {
        let applies = |d: &&Reported| plats.is_empty() || plats.contains(&d.platform);
        let reporting = reported.iter().filter(applies).count();
        let unable: Vec<&Reported> = reported
            .iter()
            .filter(applies)
            .filter(|d| !d.types.contains(t))
            .collect();
        if reporting == 0 {
            continue;
        }
        items.push(TypeSupport {
            setting_type: t.to_string(),
            reporting,
            unsupported: unable.len(),
            examples: unable
                .iter()
                .take(5)
                .map(|d| Example {
                    id: d.id,
                    hostname: d.hostname.clone(),
                    os_version: d.os_version.clone(),
                })
                .collect(),
        });
    }
    SupportAnswer {
        devices,
        reporting: reported.len(),
        items,
    }
}

/// `GET /api/v1/setting-types/support?group_id=`.
pub async fn support(
    State(st): State<AppState>,
    Query(q): Query<SupportQuery>,
) -> ApiResult<Json<SupportAnswer>> {
    let groups = match (q.group_id, crate::rbac::scope()) {
        (Some(g), Some(s)) if !s.contains(&g) => return Err(ApiError::NotFound),
        (Some(g), _) => Some(vec![g]),
        (None, Some(s)) => Some(s),
        (None, None) => None,
    };
    #[allow(clippy::type_complexity)]
    let rows: Vec<(Uuid, Option<String>, String, Option<String>, Option<Value>)> = sqlx::query_as(
        "SELECT d.id, d.hostname, d.platform, d.os_version, i.data->'setting_types'
           FROM devices d
           LEFT JOIN device_inventory i ON i.device_id = d.id AND i.section = 'mdm'
          WHERE d.tenant_id = $1 AND d.status <> 'retired'
            AND ($2::uuid[] IS NULL OR d.device_group_id = ANY($2))",
    )
    .bind(st.tenant_id)
    .bind(groups.as_deref())
    .fetch_all(&st.pool)
    .await?;
    let devices = rows.len();
    let reported: Vec<Reported> = rows
        .into_iter()
        .filter_map(|(id, hostname, platform, os_version, types)| {
            let types = types?
                .as_array()?
                .iter()
                .filter_map(|t| t.as_str().map(str::to_string))
                .collect();
            Some(Reported {
                id,
                hostname,
                platform,
                os_version,
                types,
            })
        })
        .collect();
    Ok(Json(summarise(devices, &reported)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn dev(platform: &str, types: &[&str]) -> Reported {
        Reported {
            id: Uuid::new_v4(),
            hostname: Some(format!("{platform}-pc")),
            platform: platform.into(),
            os_version: None,
            types: types.iter().map(|t| t.to_string()).collect(),
        }
    }

    #[test]
    fn counts_only_devices_of_the_types_platform() {
        let win10 = dev(
            "windows",
            &[
                "windows.remove_apps@1",
                "desktop.firewall@1",
                "desktop.password@1",
            ],
        );
        let win7 = dev("windows", &["desktop.password@1"]);
        let linux = dev("linux", &["desktop.password@1", "desktop.firewall@1"]);
        let v = serde_json::to_value(summarise(5, &[win10, win7, linux])).unwrap();
        assert_eq!(v["devices"], 5);
        assert_eq!(v["reporting"], 3);
        let item = |t: &str| {
            v["items"]
                .as_array()
                .unwrap()
                .iter()
                .find(|i| i["type"] == t)
                .cloned()
        };
        let remove = item("windows.remove_apps@1").unwrap();
        assert_eq!(remove["reporting"], 2, "only Windows devices");
        assert_eq!(remove["unsupported"], 1);
        assert_eq!(remove["examples"][0]["hostname"], "windows-pc");
        let fw = item("desktop.firewall@1").unwrap();
        assert_eq!(
            (fw["reporting"].clone(), fw["unsupported"].clone()),
            (json!(3), json!(1))
        );
        assert_eq!(item("desktop.password@1").unwrap()["unsupported"], 0);
        // No Android device reports: Android types are left out.
        assert!(item("android.password@1").is_none());
    }
}
