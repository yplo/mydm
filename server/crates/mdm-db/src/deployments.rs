// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Trial, A/B and gradual deployment of approved app versions (`app`) and Windows updates
//! (`os_update`), with the phases of agent releases (`mdm_core::updates`; PLAN.md, "Agent and
//! server updates from the console"). Options per kind in the settings `app_rollout.*` and
//! `os_update_rollout.*`.

use chrono::{DateTime, Utc};
use mdm_core::updates::{bucket, offered_in_phase, Phase, PhaseState, Slot, Strategy};
use serde::Serialize;
use serde_json::Value;
use sqlx::{FromRow, PgConnection, PgPool};
use std::collections::HashMap;
use uuid::Uuid;

pub const APP: &str = "app";
pub const OS_UPDATE: &str = "os_update";

/// Settings prefix of a kind.
pub fn prefix(kind: &str) -> &'static str {
    if kind == OS_UPDATE {
        "os_update_rollout"
    } else {
        "app_rollout"
    }
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct Row {
    pub kind: String,
    pub item_id: String,
    pub label: Option<String>,
    pub phase: String,
    pub phase_started_at: DateTime<Utc>,
    pub promoted_at: Option<DateTime<Utc>>,
    pub promoted_by: Option<String>,
    pub stats: Value,
    pub updated_at: DateTime<Utc>,
}

pub async fn list(pool: &PgPool, tenant_id: Uuid, kind: Option<&str>) -> sqlx::Result<Vec<Row>> {
    sqlx::query_as(
        "SELECT kind, item_id, label, phase, phase_started_at, promoted_at, promoted_by, stats, updated_at
           FROM deployment_rollouts WHERE tenant_id = $1 AND ($2::text IS NULL OR kind = $2)
          ORDER BY updated_at DESC LIMIT 500",
    )
    .bind(tenant_id)
    .bind(kind)
    .fetch_all(pool)
    .await
}

/// Create or move one item's rollout (`phase_started_at` changes only with the phase).
#[allow(clippy::too_many_arguments)]
pub async fn set(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    kind: &str,
    item_id: &str,
    label: &str,
    phase: &str,
    started: DateTime<Utc>,
    stats: &Value,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO deployment_rollouts (tenant_id, kind, item_id, label, phase, phase_started_at, stats)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (tenant_id, kind, item_id) DO UPDATE SET
             phase_started_at = CASE WHEN deployment_rollouts.phase = $5
                                     THEN deployment_rollouts.phase_started_at ELSE now() END,
             phase = $5, label = $4, stats = $7, updated_at = now()",
    )
    .bind(tenant_id)
    .bind(kind)
    .bind(item_id)
    .bind(label)
    .bind(phase)
    .bind(started)
    .bind(stats)
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn promote(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    kind: &str,
    item_id: &str,
    by: &str,
) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE deployment_rollouts SET promoted_at = now(), promoted_by = $4, updated_at = now()
          WHERE tenant_id = $1 AND kind = $2 AND item_id = $3 AND promoted_at IS NULL",
    )
    .bind(tenant_id)
    .bind(kind)
    .bind(item_id)
    .bind(by)
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
}

/// The options of a kind from the settings, and its trial group's ID.
pub async fn strategy(
    pool: &PgPool,
    tenant_id: Uuid,
    kind: &str,
    v: &crate::settings::Values,
) -> sqlx::Result<(Strategy, Option<Uuid>)> {
    let p = prefix(kind);
    let k = |s: &str| format!("{p}.{s}");
    let trial =
        crate::agent_updates::resolve_group(pool, tenant_id, &v.str(&k("trial_group"))).await?;
    Ok((
        Strategy {
            delay_hours: 0,
            trial: trial.is_some(),
            trial_hours: v.int(&k("trial_hours")),
            trial_min_devices: v.int(&k("trial_min_devices")).max(0) as u32,
            ab_percent: v.int(&k("ab_percent")).clamp(0, 100) as u8,
            ab_hours: v.int(&k("ab_hours")),
            require_promotion: v.bool(&k("require_promotion")),
            max_failure_percent: v.int(&k("max_failure_percent")).clamp(0, 100) as u8,
            stages: mdm_core::updates::parse_stages(&v.str(&k("stages"))).unwrap_or_default(),
            spread_days: v.int(&k("spread_days")),
        },
        trial,
    ))
}

/// Whether the options do anything (otherwise items go to every group at once, as before).
pub fn active(s: &Strategy) -> bool {
    s.trial || (s.ab_percent > 0 && s.ab_hours > 0) || s.require_promotion || s.spread_days > 0
}

/// Devices of the given groups and of the others, and how many of each are compliant:
/// ((b devices, b compliant), (a devices, a compliant)).
pub async fn compliance_split(
    pool: &PgPool,
    tenant_id: Uuid,
    b_groups: &[Uuid],
) -> sqlx::Result<((i64, i64), (i64, i64))> {
    let (b, b_ok, a, a_ok): (i64, i64, i64, i64) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE device_group_id = ANY($2)),
                count(*) FILTER (WHERE device_group_id = ANY($2) AND compliance = 'compliant'),
                count(*) FILTER (WHERE device_group_id IS NULL OR NOT device_group_id = ANY($2)),
                count(*) FILTER (WHERE (device_group_id IS NULL OR NOT device_group_id = ANY($2)) AND compliance = 'compliant')
           FROM devices WHERE tenant_id = $1 AND status = 'active'",
    )
    .bind(tenant_id)
    .bind(b_groups)
    .fetch_one(pool)
    .await?;
    Ok(((b, b_ok), (a, a_ok)))
}

/// Windows update results the WSUS endpoint recorded since `since`: (devices that installed it,
/// devices where it failed, trial-group devices that installed it).
pub async fn os_update_results(
    pool: &PgPool,
    tenant_id: Uuid,
    update_id: &str,
    since: DateTime<Utc>,
    trial_group: Option<Uuid>,
) -> sqlx::Result<(i64, i64, i64)> {
    sqlx::query_as(
        "SELECT count(DISTINCT e.device_id) FILTER (WHERE e.hresult = 0),
                count(DISTINCT e.device_id) FILTER (WHERE e.hresult <> 0),
                count(DISTINCT e.device_id) FILTER (WHERE e.hresult = 0 AND $4::uuid IS NOT NULL
                                                     AND d.device_group_id = $4)
           FROM wsus_events e JOIN devices d ON d.id = e.device_id
          WHERE e.tenant_id = $1 AND lower(e.update_id) = lower($2) AND e.received_at >= $3",
    )
    .bind(tenant_id)
    .bind(update_id)
    .bind(since)
    .bind(trial_group)
    .fetch_one(pool)
    .await
}

/// Roll out now: the item skips its remaining phases. Not for a halted item.
pub async fn complete_now(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    kind: &str,
    item_id: &str,
    by: &str,
) -> sqlx::Result<bool> {
    Ok(sqlx::query(
        "UPDATE deployment_rollouts SET phase = 'complete', phase_started_at = now(),
                promoted_at = COALESCE(promoted_at, now()), promoted_by = COALESCE(promoted_by, $4),
                updated_at = now()
          WHERE tenant_id = $1 AND kind = $2 AND item_id = $3 AND phase NOT IN ('halted', 'complete')",
    )
    .bind(tenant_id)
    .bind(kind)
    .bind(item_id)
    .bind(by)
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
}

/// What the phase gate needs for one kind: the options, the trial group and the rollout rows
/// (used by mdm-api's deployment engine and by mdm-device's install plans, docs/contracts/v1.md §38).
pub struct PhaseGate {
    pub strategy: Strategy,
    pub trial_group: Option<Uuid>,
    pub active: bool,
    /// Rollout rows by item.
    pub rows: HashMap<String, Row>,
}

impl PhaseGate {
    pub async fn load(
        pool: &PgPool,
        tenant_id: Uuid,
        v: &crate::settings::Values,
        kind: &str,
    ) -> sqlx::Result<PhaseGate> {
        let (strategy, trial_group) = strategy(pool, tenant_id, kind, v).await?;
        let rows = list(pool, tenant_id, Some(kind))
            .await?
            .into_iter()
            .map(|r| (r.item_id.clone(), r))
            .collect();
        Ok(PhaseGate {
            active: active(&strategy),
            strategy,
            trial_group,
            rows,
        })
    }

    /// Whether `item` may go to a group (apps: `id` = the group) or a device (Windows updates:
    /// `id` = the device, `group` its group) now. An item the engine hasn't seen yet waits.
    pub fn allows(&self, item: &str, id: Uuid, group: Option<Uuid>, now: DateTime<Utc>) -> bool {
        if !self.active {
            return true;
        }
        let Some(r) = self.rows.get(item) else {
            return false;
        };
        let p = PhaseState {
            phase: Phase::parse(&r.phase),
            since: r.phase_started_at,
            strategy: self.strategy.clone(),
        };
        let slot = Slot {
            in_trial: self.trial_group.is_some() && group == self.trial_group,
            bucket: bucket(id),
            extra_delay_hours: 0,
        };
        offered_in_phase(&p, &slot, now)
    }
}
