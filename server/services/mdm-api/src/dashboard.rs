// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `GET /api/v1/dashboard`: the console's home page in one read-only answer
//! (docs/design/console-look-and-feel-icons-and-layout.md, "Dashboard home";
//! docs/design/compliance-configuration.md, "Fleet dashboard"). Everything here is over the live
//! devices in the caller's device-group scope, and needs `device.view`. Devices that send no
//! compliance report are counted as not reporting, never as failing (AGENTS.md rule 5).

use crate::AppState;
use axum::{extract::State, Json};
use mdm_db::{compliance, dashboard as db};
use mdm_http::ApiResult;
use serde::Serialize;
use std::collections::BTreeMap;
use uuid::Uuid;

/// A count under a key (a platform, a compliance state).
#[derive(Debug, Serialize, PartialEq)]
pub struct Count {
    pub key: String,
    pub devices: i64,
}

/// The devices tiles.
#[derive(Debug, Serialize, PartialEq)]
pub struct Devices {
    /// Live devices in scope.
    pub total: i64,
    pub by_platform: Vec<Count>,
    /// By the last policy report: `compliant`, `non_compliant`, other states as the agent sent
    /// them, and `not_reporting` for devices that never sent one.
    pub by_compliance: Vec<Count>,
    /// Seen before, but not within `not_seen_days`.
    pub not_seen: i64,
    /// Enrolled but never seen since (pending enrollments, devices that never synced).
    pub never_seen: i64,
}

#[derive(Debug, Serialize)]
pub struct PlatformCount {
    pub platform: String,
    pub devices: i64,
}

/// The compliance profile tiles: rate per profile and platform, per device group, and the
/// desktop devices that report no profile result at all.
#[derive(Debug, Serialize)]
pub struct Compliance {
    pub by_profile: Vec<compliance::ProfileSummary>,
    pub by_group: Vec<db::GroupCompliance>,
    pub not_reporting: Vec<PlatformCount>,
}

#[derive(Debug, Serialize)]
pub struct Dashboard {
    /// Setting `devices.not_seen_days`.
    pub not_seen_days: i64,
    pub devices: Devices,
    pub compliance: Compliance,
}

fn caller_groups() -> Option<Vec<Uuid>> {
    crate::rbac::PRINCIPAL
        .try_with(|p| p.device_groups.clone())
        .ok()
        .flatten()
}

/// Sums the per-combination rows into the tiles, largest first, keys alphabetical on a tie.
pub fn sum_devices(rows: &[db::DeviceCount]) -> Devices {
    let mut platforms: BTreeMap<String, i64> = BTreeMap::new();
    let mut states: BTreeMap<String, i64> = BTreeMap::new();
    let (mut total, mut not_seen, mut never_seen) = (0, 0, 0);
    for r in rows {
        total += r.devices;
        *platforms.entry(r.platform.clone()).or_default() += r.devices;
        let state = r
            .compliance
            .clone()
            .unwrap_or_else(|| "not_reporting".into());
        *states.entry(state).or_default() += r.devices;
        match r.seen.as_str() {
            "not_seen" => not_seen += r.devices,
            "never" => never_seen += r.devices,
            _ => {}
        }
    }
    let sorted = |m: BTreeMap<String, i64>| {
        let mut v: Vec<Count> = m
            .into_iter()
            .map(|(key, devices)| Count { key, devices })
            .collect();
        v.sort_by(|a, b| b.devices.cmp(&a.devices).then(a.key.cmp(&b.key)));
        v
    };
    Devices {
        total,
        by_platform: sorted(platforms),
        by_compliance: sorted(states),
        not_seen,
        never_seen,
    }
}

/// The fleet at a glance: devices by platform, by compliance and by when they were last seen,
/// and compliance profile rates by profile, platform and group.
pub async fn get(State(st): State<AppState>) -> ApiResult<Json<Dashboard>> {
    let groups = caller_groups();
    let groups = groups.as_deref();
    let v = st.settings.get(&st.pool, st.tenant_id).await?;
    let not_seen_days = v.int("devices.not_seen_days");
    let days = i32::try_from(not_seen_days).unwrap_or(i32::MAX);
    let rows = db::device_counts(&st.pool, st.tenant_id, groups, days).await?;
    let by_profile = compliance::summary(&st.pool, st.tenant_id, groups, None).await?;
    let by_group = db::compliance_by_group(&st.pool, st.tenant_id, groups).await?;
    let not_reporting = compliance::not_reporting(&st.pool, st.tenant_id, groups, None)
        .await?
        .into_iter()
        .map(|(platform, devices)| PlatformCount { platform, devices })
        .collect();
    Ok(Json(Dashboard {
        not_seen_days,
        devices: sum_devices(&rows),
        compliance: Compliance {
            by_profile,
            by_group,
            not_reporting,
        },
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(platform: &str, compliance: Option<&str>, seen: &str, devices: i64) -> db::DeviceCount {
        db::DeviceCount {
            platform: platform.into(),
            compliance: compliance.map(String::from),
            seen: seen.into(),
            devices,
        }
    }

    #[test]
    fn devices_without_a_report_are_not_reporting_never_failing() {
        let d = sum_devices(&[
            row("windows", Some("compliant"), "recent", 5),
            row("windows", Some("non_compliant"), "not_seen", 2),
            row("linux", None, "never", 3),
            row("android", Some("compliant"), "recent", 1),
        ]);
        assert_eq!(d.total, 11);
        assert_eq!(d.not_seen, 2);
        assert_eq!(d.never_seen, 3);
        let key = |v: &[Count]| -> Vec<(String, i64)> {
            v.iter().map(|c| (c.key.clone(), c.devices)).collect()
        };
        assert_eq!(
            key(&d.by_platform),
            vec![
                ("windows".into(), 7),
                ("linux".into(), 3),
                ("android".into(), 1)
            ]
        );
        assert_eq!(
            key(&d.by_compliance),
            vec![
                ("compliant".into(), 6),
                ("not_reporting".into(), 3),
                ("non_compliant".into(), 2)
            ]
        );
    }
}
