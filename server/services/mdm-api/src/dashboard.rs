// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `GET /api/v1/dashboard`: the console's home page in one read-only answer
//! (docs/design/console-look-and-feel-icons-and-layout.md, "Dashboard home";
//! docs/design/compliance-configuration.md, "Fleet dashboard"). Everything here is over the live
//! devices in the caller's device-group scope, and needs `device.view`. Devices that send no
//! compliance report are counted as not reporting, never as failing (AGENTS.md rule 5).
//!
//! What needs attention comes with it, each part only for a caller who may see the same items
//! on its own page (the route itself needs only `device.view`): certificates and signing keys
//! ending (`key.view`, from `pki::load_health`), approvals waiting (per kind the permission of
//! its list, devices in the caller's groups only) and recently failed commands (`commands_failed`,
//! also `GET /api/v1/commands/failed`). A part left out is not the caller's to see, never zero,
//! with one exception: an approval kind whose two-admin rule is off (`vault.approval_required`,
//! `settings.two_admin`, `roles.two_admin`, `devices.replace_approval`) is left out while nothing of
//! that kind waits.

use crate::AppState;
use axum::{
    extract::{Query, State},
    Json,
};
use mdm_db::{compliance, dashboard as db};
use mdm_http::ApiResult;
use serde::{Deserialize, Serialize};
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
    /// Certificate health as `GET /api/v1/pki/health` gives it: CAs, signing keys and issued
    /// certificates ending. Only with `key.view`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificates: Option<crate::pki::PkiHealth>,
    /// Approvals waiting, one entry per kind the caller may see on its own page (each kind's
    /// list permission, `APPROVAL_PERMISSIONS`); device-bound kinds count only the caller's
    /// groups. A kind left out is not the caller's to see, or its two-admin rule is off and
    /// nothing waits (`switched_off`). Absent when no kind is left.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approvals: Option<Vec<db::Waiting>>,
    /// Commands that failed recently on devices in the caller's groups.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failed_commands: Option<FailedCommands>,
    /// Since when the audit log doesn't reach the log server, once that has lasted an hour. Only
    /// with `setting.view`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_forwarding_failing_since: Option<chrono::DateTime<chrono::Utc>>,
    /// Live Windows, Linux and FreeBSD devices by their clock (`mdm_db::dashboard::clock_sql`):
    /// what `GET /api/v1/devices?clock=` lists (added 30 Dec 2026).
    pub clocks: Clocks,
}

/// Device clocks against the setting `devices.clock_off_secs`.
#[derive(Debug, Serialize, Default)]
pub struct Clocks {
    /// Setting `devices.clock_off_secs`.
    pub off_secs: i64,
    /// More than `off_secs` from MyDM's signed time when last reported.
    pub off: i64,
    pub right: i64,
    /// The agent sends no clock (older agents) or checked none yet: left out of the count.
    pub not_reported: i64,
}

/// Commands devices ran or refused within `days` that failed (`failed`, `rejected`).
#[derive(Debug, Serialize)]
pub struct FailedCommands {
    /// Setting `devices.failed_commands_days`.
    pub days: i64,
    pub commands: i64,
    pub by_type: Vec<db::FailedType>,
}

/// The permission each approval kind's own list needs (`rbac.rs`): the home page shows a kind
/// only to a caller holding it.
pub const APPROVAL_PERMISSIONS: &[(&str, &str)] = &[
    ("admin_access", "device.view"),
    ("credential_view", "secret.view_admin_password"),
    ("store", "app.view"),
    ("app_control", "app_control.view"),
    ("settings", "setting.view"),
    ("script", "script.approve"),
    ("reconnect", "device.reconnect"),
    ("replacement", "device.replace"),
    ("keys", "key.view"),
    ("roles", "role.manage"),
];

/// Approval kinds that only exist while a two-admin rule is on: with the rule off nothing new
/// arrives, so the kind is left out unless something still waits from before.
pub fn switched_off(kind: &str, v: &mdm_db::settings::Values) -> bool {
    match kind {
        "credential_view" => !v.bool("vault.approval_required"),
        // Turning `keys.two_admin` or `roles.two_admin` off is such a request too.
        "settings" => {
            !v.bool("settings.two_admin") && !v.bool("keys.two_admin") && !v.bool("roles.two_admin")
        }
        "keys" => !v.bool("keys.two_admin"),
        "roles" => !v.bool("roles.two_admin"),
        "replacement" => v.str("devices.replace_approval") != "required",
        _ => false,
    }
}

/// The approval kinds a caller holding `has` may see.
pub fn visible_kinds(has: impl Fn(&str) -> bool) -> Vec<&'static str> {
    APPROVAL_PERMISSIONS
        .iter()
        .filter(|(_, perm)| has(perm))
        .map(|(kind, _)| *kind)
        .collect()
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
    let days = days_i32(not_seen_days);
    let rows = db::device_counts(&st.pool, st.tenant_id, groups, days).await?;
    let by_profile = compliance::summary(&st.pool, st.tenant_id, groups, None).await?;
    let by_group = db::compliance_by_group(&st.pool, st.tenant_id, groups).await?;
    let not_reporting = compliance::not_reporting(&st.pool, st.tenant_id, groups, None)
        .await?
        .into_iter()
        .map(|(platform, devices)| PlatformCount { platform, devices })
        .collect();
    let certificates = if crate::rbac::grants("key.view") {
        Some(crate::pki::load_health(&st).await?)
    } else {
        None
    };
    let log_forwarding_failing_since = if crate::rbac::grants("setting.view") {
        crate::syslog::stalled_since(&st, &v).await?
    } else {
        None
    };
    let kinds = visible_kinds(crate::rbac::grants);
    let mut approvals = db::waiting(&st.pool, st.tenant_id, groups, &kinds).await?;
    approvals.retain(|w| w.waiting > 0 || !switched_off(&w.kind, &v));
    let approvals = (!approvals.is_empty()).then_some(approvals);
    let failed_days = v.int("devices.failed_commands_days");
    let by_type = db::failed_by_type(&st.pool, st.tenant_id, groups, days_i32(failed_days)).await?;
    let off_secs = v.int("devices.clock_off_secs");
    let mut clocks = Clocks {
        off_secs,
        ..Clocks::default()
    };
    for (state, n) in db::clock_counts(&st.pool, st.tenant_id, groups, off_secs).await? {
        match state.as_str() {
            "off" => clocks.off += n,
            "right" => clocks.right += n,
            _ => clocks.not_reported += n,
        }
    }
    Ok(Json(Dashboard {
        not_seen_days,
        devices: sum_devices(&rows),
        compliance: Compliance {
            by_profile,
            by_group,
            not_reporting,
        },
        clocks,
        certificates,
        approvals,
        failed_commands: Some(FailedCommands {
            days: failed_days,
            commands: by_type.iter().map(|t| t.commands).sum(),
            by_type,
        }),
        log_forwarding_failing_since,
    }))
}

pub(crate) fn days_i32(d: i64) -> i32 {
    i32::try_from(d).unwrap_or(i32::MAX)
}

#[derive(Debug, Deserialize)]
pub struct FailedQuery {
    /// Only this command type.
    #[serde(default, rename = "type")]
    pub kind: Option<String>,
    #[serde(default)]
    pub limit: Option<i64>,
    #[serde(default)]
    pub offset: Option<i64>,
}

/// Recently failed commands, newest first.
#[derive(Debug, Serialize)]
pub struct FailedAnswer {
    /// Setting `devices.failed_commands_days`.
    pub days: i64,
    pub items: Vec<db::FailedCommand>,
    pub total: i64,
}

/// Commands that failed on devices in the caller's groups within `devices.failed_commands_days`:
/// the home page's failed commands, one by one.
pub async fn commands_failed(
    State(st): State<AppState>,
    Query(q): Query<FailedQuery>,
) -> ApiResult<Json<FailedAnswer>> {
    mdm_http::check_len("type", q.kind.as_deref(), 64)?;
    let groups = caller_groups();
    let v = st.settings.get(&st.pool, st.tenant_id).await?;
    let days = v.int("devices.failed_commands_days");
    let (items, total) = db::failed_commands(
        &st.pool,
        st.tenant_id,
        groups.as_deref(),
        days_i32(days),
        q.kind.as_deref(),
        mdm_http::page_limit(q.limit),
        mdm_http::page_offset(q.offset),
    )
    .await?;
    Ok(Json(FailedAnswer { days, items, total }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rbac::Role;

    #[test]
    fn each_approval_kind_needs_the_permission_of_its_own_list() {
        for (kind, perm) in APPROVAL_PERMISSIONS {
            assert!(
                db::APPROVAL_KINDS.iter().any(|(k, _)| k == kind),
                "{kind} has no count"
            );
            assert!(
                crate::roles::PERMISSIONS.iter().any(|(p, _, _)| p == perm),
                "{perm} is not a permission"
            );
        }
        assert_eq!(db::APPROVAL_KINDS.len(), APPROVAL_PERMISSIONS.len());
        assert_eq!(
            visible_kinds(|p| Role::ReadOnly.grants(p)),
            ["admin_access", "store", "app_control", "settings"]
        );
        assert_eq!(
            visible_kinds(|p| Role::Helpdesk.grants(p)),
            [
                "admin_access",
                "credential_view",
                "store",
                "app_control",
                "settings",
                "reconnect"
            ]
        );
        assert_eq!(visible_kinds(|p| Role::Owner.grants(p)).len(), 10);
    }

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
