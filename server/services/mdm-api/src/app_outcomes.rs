// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! How a catalog app does on the devices whose policies have it: installed, failed and why,
//! waiting or only offered (docs/design/app-lifecycle-and-internal-app-store.md, "Has it worked
//! here"). Read from each device's latest report, so an admin sees it before the app goes into
//! another policy.

use crate::app_updates::payload_of;
use crate::rbac::scope;
use crate::AppState;
use axum::extract::{Path, State};
use axum::Json;
use mdm_http::{ApiError, ApiResult};
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

/// A store app someone tried is only "offered" again in the next report: its failures are looked
/// for this far back.
const TRIED_DAYS: i32 = 14;
/// On at most this many devices, the ones heard from last.
const TRIED_DEVICES: usize = 100;
/// Devices named per reason.
const NAMED: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Installed,
    Failed,
    Waiting,
    /// Offered in the App Store, or an upgrade where the app isn't.
    NotAsked,
    Unsupported,
}

fn outcome(state: &str, detail: &str) -> Option<Outcome> {
    Some(match state {
        "compliant" | "applied" => {
            if ["offered in the app store", "not installed here"]
                .iter()
                .any(|s| detail.contains(s))
            {
                Outcome::NotAsked
            } else {
                Outcome::Installed
            }
        }
        "failed" => Outcome::Failed,
        "pending" => Outcome::Waiting,
        "unsupported" => Outcome::Unsupported,
        _ => return None,
    })
}

#[derive(Debug, Serialize)]
pub struct OutcomeDevice {
    pub device_id: Uuid,
    pub hostname: Option<String>,
}

/// Devices the app failed on for the same reason.
#[derive(Debug, Serialize)]
pub struct FailedFor {
    /// As the device reported it.
    pub detail: String,
    pub devices: i64,
    /// The first of them by name.
    pub on: Vec<OutcomeDevice>,
}

/// Devices whose policies have the app, by what their latest report says about it.
#[derive(Debug, Default, Serialize)]
pub struct AppOutcomes {
    pub installed: i64,
    pub failed: i64,
    pub waiting: i64,
    /// Offered in the App Store, or an upgrade on a device without the app.
    pub not_asked: i64,
    pub unsupported: i64,
    /// Their latest report doesn't have the app yet.
    pub not_reported: i64,
    /// The most common reason first.
    pub failures: Vec<FailedFor>,
}

type Key = (String, String);
/// A device with its name, and the state and detail it reported.
type Row = (Uuid, Option<String>, Option<String>, Option<String>);

/// The settings that bring the app, per device group.
async fn settings_of(st: &AppState, app: Uuid) -> ApiResult<BTreeMap<Uuid, BTreeSet<Key>>> {
    let rows: Vec<(Uuid, Value)> = sqlx::query_as(
        "SELECT a.group_id, v.envelope FROM group_policy_assignments a
           JOIN device_groups g ON g.tenant_id = a.tenant_id AND g.id = a.group_id AND g.deleted_at IS NULL
           JOIN policy_versions v ON v.tenant_id = a.tenant_id AND v.policy_id = a.policy_id AND v.version = a.version
          WHERE a.tenant_id = $1 AND ($2::uuid[] IS NULL OR a.group_id = ANY($2))",
    )
    .bind(st.tenant_id)
    .bind(scope())
    .fetch_all(&st.pool)
    .await?;
    let app = app.to_string();
    let mut out: BTreeMap<Uuid, BTreeSet<Key>> = BTreeMap::new();
    for (group, envelope) in rows {
        let Ok(p) = payload_of(&envelope) else {
            continue;
        };
        for s in p.settings {
            let takes_away = s.value["action"] == "remove" || s.value["installType"] == "BLOCKED";
            if s.value.pointer("/mdm/app_id").and_then(Value::as_str) == Some(&app) && !takes_away {
                out.entry(group).or_default().insert((s.setting_type, s.id));
            }
        }
    }
    Ok(out)
}

/// `GET /api/v1/apps/{id}/outcomes`: how the app does on the devices whose policies have it.
pub async fn show(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<AppOutcomes>> {
    let platform: Option<String> =
        sqlx::query_scalar("SELECT platform FROM apps WHERE tenant_id = $1 AND id = $2")
            .bind(st.tenant_id)
            .bind(id)
            .fetch_optional(&st.pool)
            .await?;
    let platform = platform.ok_or(ApiError::NotFound)?;
    let mut out = AppOutcomes::default();
    let mut why: BTreeMap<String, Vec<OutcomeDevice>> = BTreeMap::new();
    for (group, keys) in settings_of(&st, id).await? {
        let (types, ids): (Vec<String>, Vec<String>) = keys.into_iter().unzip();
        // A device's results for these settings; none in its latest report: `state` is null.
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT d.id, d.hostname, x.state, x.detail
               FROM devices d
               LEFT JOIN LATERAL (
                    SELECT r.settings FROM device_reports r
                     WHERE r.device_id = d.id AND r.tenant_id = d.tenant_id
                     ORDER BY r.id DESC LIMIT 1) l ON true
               LEFT JOIN LATERAL (
                    SELECT e->>'state' AS state, e->>'detail' AS detail
                      FROM jsonb_array_elements(l.settings) e
                      JOIN unnest($4::text[], $5::text[]) k(ty, id)
                        ON e->>'type' = k.ty AND e->>'id' = k.id
                     ORDER BY e->>'state' = 'failed' DESC LIMIT 1) x ON true
              WHERE d.tenant_id = $1 AND d.device_group_id = $2 AND d.platform = $3
                AND d.status = 'active'
              ORDER BY d.last_seen DESC NULLS LAST, d.id",
        )
        .bind(st.tenant_id)
        .bind(group)
        .bind(&platform)
        .bind(&types)
        .bind(&ids)
        .fetch_all(&st.pool)
        .await?;
        let mut offered: Vec<(Uuid, Option<String>)> = vec![];
        for (device_id, hostname, state, detail) in rows {
            let detail = detail.unwrap_or_default();
            match state.and_then(|s| outcome(&s, &detail)) {
                Some(Outcome::Installed) => out.installed += 1,
                Some(Outcome::Waiting) => out.waiting += 1,
                Some(Outcome::Unsupported) => out.unsupported += 1,
                Some(Outcome::NotAsked) => offered.push((device_id, hostname)),
                Some(Outcome::Failed) => why.entry(detail).or_default().push(OutcomeDevice {
                    device_id,
                    hostname,
                }),
                None => out.not_reported += 1,
            }
        }
        // Someone tried it from the store and it failed: the next round only offers it again.
        let look: Vec<Uuid> = offered.iter().take(TRIED_DEVICES).map(|d| d.0).collect();
        let tried: Vec<(Uuid, Option<String>)> = if look.is_empty() {
            vec![]
        } else {
            sqlx::query_as(
                "SELECT DISTINCT ON (r.device_id) r.device_id, e->>'detail'
                   FROM device_reports r
                  CROSS JOIN LATERAL jsonb_array_elements(r.settings) e
                   JOIN unnest($3::text[], $4::text[]) k(ty, id)
                     ON e->>'type' = k.ty AND e->>'id' = k.id
                  WHERE r.tenant_id = $1 AND r.device_id = ANY($2)
                    AND r.received_at > now() - make_interval(days => $5)
                    AND e->>'state' = 'failed'
                  ORDER BY r.device_id, r.id DESC",
            )
            .bind(st.tenant_id)
            .bind(&look)
            .bind(&types)
            .bind(&ids)
            .bind(TRIED_DAYS)
            .fetch_all(&st.pool)
            .await?
        };
        let mut tried: BTreeMap<Uuid, Option<String>> = tried.into_iter().collect();
        for (device_id, hostname) in offered {
            match tried.remove(&device_id) {
                Some(detail) => {
                    why.entry(detail.unwrap_or_default())
                        .or_default()
                        .push(OutcomeDevice {
                            device_id,
                            hostname,
                        })
                }
                None => out.not_asked += 1,
            }
        }
    }
    out.failures = why
        .into_iter()
        .map(|(detail, mut on)| {
            let devices = on.len() as i64;
            on.sort_by(|a, b| a.hostname.cmp(&b.hostname));
            on.truncate(NAMED);
            FailedFor {
                detail,
                devices,
                on,
            }
        })
        .collect();
    out.failures.sort_by_key(|a| std::cmp::Reverse(a.devices));
    out.failed = out.failures.iter().map(|f| f.devices).sum();
    Ok(Json(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offered_is_not_installed() {
        assert_eq!(outcome("compliant", ""), Some(Outcome::Installed));
        assert_eq!(
            outcome("applied", "Windows lists it as \"X\", version 1"),
            Some(Outcome::Installed)
        );
        for d in [
            "offered in the app store",
            "another version is offered in the app store",
            "not installed here: nothing to upgrade",
        ] {
            assert_eq!(outcome("compliant", d), Some(Outcome::NotAsked), "{d}");
        }
        assert_eq!(outcome("failed", "x"), Some(Outcome::Failed));
        assert_eq!(outcome("something new", ""), None);
    }
}
