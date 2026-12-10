// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Trial, A/B and gradual deployment of approved app versions and Windows updates (PLAN.md,
//! "Agent and server updates from the console"). The same phases as agent releases
//! (`mdm_core::updates::next_phase`): waiting -> trial -> A/B test -> waiting for Promote ->
//! gradual stages -> complete, or halted.
//!
//! - **Apps** move per device group (a policy is per group): the trial group first, then the
//!   groups whose bucket falls in the A/B share, then by stages. The app update engine
//!   (`app_updates::plan_rollout`) asks [`Gate::allows`] before moving a group to a version on its
//!   own; a rollout an admin starts by hand, and pins, are not gated. Health: the compliant
//!   share of devices in B groups against the rest; worse by more than `max_failure_percent`
//!   points halts the tracked app.
//! - **Windows updates** move per device (the WSUS endpoint knows the device): the trial group's
//!   devices first, then the A/B share and stages by device bucket. Health: installs the
//!   endpoint recorded (`wsus_events`), failed against succeeded.
//!
//! Without any option set (`deployments::active`) nothing is gated: items go out as before.

use crate::AppState;
use axum::extract::{Path, Query, State};
use axum::Json;
use chrono::{DateTime, Duration, Utc};
use mdm_core::updates::{next_phase, Health, Phase, Step};
use mdm_db::{audit, deployments as db};
use mdm_http::{ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use uuid::Uuid;

const ACTOR: &str = "system:deployment";

/// The phase gate of a kind (`mdm_db::deployments::PhaseGate`), loaded with this service's state.
pub struct Gate(pub db::PhaseGate);

impl std::ops::Deref for Gate {
    type Target = db::PhaseGate;
    fn deref(&self) -> &db::PhaseGate {
        &self.0
    }
}

impl Gate {
    pub async fn load(st: &AppState, kind: &str) -> anyhow::Result<Gate> {
        let v = st.settings.get(&st.pool, st.tenant_id).await?;
        Ok(Gate(
            db::PhaseGate::load(&st.pool, st.tenant_id, &v, kind).await?,
        ))
    }
}

pub fn app_item(source_id: Uuid, version: &str) -> String {
    format!("{source_id}:{version}")
}

/// One round for a kind: create rollouts for newly approved items, measure health and move
/// phases on (or halt). Audited as `deployment.phase` / `deployment.halt`.
pub async fn round(st: &AppState, kind: &str) -> anyhow::Result<()> {
    let gate = Gate::load(st, kind).await?;
    if !gate.active {
        return Ok(());
    }
    let now = Utc::now();
    // (item id, label, approved at, app source)
    let mut items: Vec<(String, String, DateTime<Utc>, Option<Uuid>)> = vec![];
    if kind == db::APP {
        let names: HashMap<Uuid, String> = mdm_db::app_updates::sources(&st.pool, st.tenant_id)
            .await?
            .into_iter()
            .map(|s| (s.id, s.name))
            .collect();
        for v in mdm_db::app_updates::open_and_approved(&st.pool, st.tenant_id).await? {
            let Some(at) = v.approved_at.filter(|_| v.status == "approved") else {
                continue;
            };
            if now - at > Duration::days(90) {
                continue;
            }
            // Not tracked any more: nothing is rolled out.
            let Some(name) = names.get(&v.source_id) else {
                continue;
            };
            let label = format!("{name} {}", v.version);
            items.push((
                app_item(v.source_id, &v.version),
                label,
                at,
                Some(v.source_id),
            ));
        }
    } else {
        let rows: Vec<(String, DateTime<Utc>, Option<String>)> = sqlx::query_as(
            "SELECT a.item_id, min(a.approved_at), max(u.title) FROM update_approvals a
               LEFT JOIN os_updates u ON u.tenant_id = a.tenant_id AND lower(u.update_id::text) = lower(a.item_id)
              WHERE a.tenant_id = $1 AND a.item_kind = 'os_update' AND a.revoked_at IS NULL
                AND a.action IN ('install', 'optional') AND a.approved_at > now() - interval '60 days'
              GROUP BY a.item_id",
        )
        .bind(st.tenant_id)
        .fetch_all(&st.pool)
        .await?;
        for (id, at, title) in rows {
            items.push((
                id.to_lowercase(),
                title.unwrap_or_else(|| id.clone()),
                at,
                None,
            ));
        }
    }
    let groups: Vec<Uuid> = mdm_db::groups::list(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .map(|g| g.id)
        .collect();
    for (item, label, approved_at, source) in items {
        let row = gate.rows.get(&item);
        let (phase, since, promoted) = match row {
            Some(r) => (
                Phase::parse(&r.phase),
                r.phase_started_at,
                r.promoted_at.is_some(),
            ),
            None => (Phase::Waiting, approved_at, false),
        };
        if matches!(phase, Phase::Complete | Phase::Halted) {
            continue;
        }
        // Health.
        let (health, stats, worse) = if kind == db::APP {
            let b_groups: Vec<Uuid> = groups
                .iter()
                .copied()
                .filter(|g| gate.allows(&item, *g, Some(*g), now))
                .collect();
            let ((b, b_ok), (a, a_ok)) =
                db::compliance_split(&st.pool, st.tenant_id, &b_groups).await?;
            let trial_devices = match gate.trial_group {
                Some(t) => {
                    db::compliance_split(&st.pool, st.tenant_id, &[t])
                        .await?
                        .0
                         .0
                }
                None => 0,
            };
            let pct = |x: i64, n: i64| if n > 0 { Some(x * 100 / n) } else { None };
            let worse = match (pct(b_ok, b), pct(a_ok, a)) {
                (Some(bp), Some(ap)) if b >= 3 => {
                    ap - bp > gate.strategy.max_failure_percent as i64
                }
                _ => false,
            };
            (
                Health {
                    updated: b as u32,
                    failed: 0,
                    trial_updated: trial_devices as u32,
                },
                json!({"groups": b_groups.len(), "updated": b,
                       "b": {"devices": b, "compliant_percent": pct(b_ok, b)},
                       "a": {"devices": a, "compliant_percent": pct(a_ok, a)}}),
                worse,
            )
        } else {
            let (ok, failed, trial) =
                db::os_update_results(&st.pool, st.tenant_id, &item, approved_at, gate.trial_group)
                    .await?;
            let h = Health {
                updated: ok as u32,
                failed: failed as u32,
                trial_updated: trial as u32,
            };
            (
                h,
                json!({"updated": ok, "failed": failed, "trial_updated": trial,
                       "failure_percent": h.failure_percent()}),
                false,
            )
        };
        let step = if worse {
            Step::Halt("devices that got it are less often compliant than the others".into())
        } else {
            next_phase(
                &gate.strategy,
                phase,
                since,
                approved_at,
                promoted,
                &health,
                now,
            )
        };
        let mut tx = st.pool.begin().await?;
        let (next, action) = match &step {
            Step::Stay => (phase, None),
            Step::Move(n) => (*n, Some("deployment.phase")),
            Step::Halt(_) => (Phase::Halted, Some("deployment.halt")),
        };
        db::set(
            &mut tx,
            st.tenant_id,
            kind,
            &item,
            &label,
            next.as_str(),
            if row.is_some() { since } else { now },
            &stats,
        )
        .await?;
        if let (Step::Halt(why), Some(src)) = (&step, source) {
            mdm_db::app_updates::halt(&mut tx, st.tenant_id, src, why).await?;
        }
        if let Some(action) = action {
            audit::append(
                &mut tx,
                st.tenant_id,
                ACTOR,
                action,
                &format!("{kind}:{item}"),
                json!({"from": phase.as_str(), "to": next.as_str(), "label": label, "stats": stats,
                       "reason": match &step { Step::Halt(w) => Some(w.clone()), _ => None }}),
            )
            .await?;
        }
        tx.commit().await?;
    }
    Ok(())
}

/// Both kinds every 5 minutes (the app update engine also runs the app round before it moves
/// groups).
pub fn spawn(st: AppState) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(300));
        loop {
            tick.tick().await;
            for kind in [db::APP, db::OS_UPDATE] {
                if let Err(e) = round(&st, kind).await {
                    tracing::warn!(kind, error = %format!("{e:#}"), "deployment round");
                }
            }
        }
    });
}

#[derive(Deserialize)]
pub struct ListQuery {
    #[serde(default)]
    kind: Option<String>,
}

/// The settings that stage rollouts of one kind.
#[derive(Serialize)]
pub struct RolloutOptions {
    /// Any of them is set; otherwise nothing is held back.
    active: bool,
    trial_group: String,
    /// The trial group named above exists.
    trial_group_found: bool,
    trial_hours: i64,
    trial_min_devices: u32,
    ab_percent: u8,
    ab_hours: i64,
    require_promotion: bool,
    stages: Vec<u8>,
    spread_days: i64,
    max_failure_percent: u8,
}

#[derive(Serialize)]
pub struct Deployments {
    /// Per kind: app versions and Windows updates.
    options: std::collections::BTreeMap<String, RolloutOptions>,
    rollouts: Vec<db::Row>,
}

/// `GET /api/v1/deployments[?kind=app|os_update]`: rollouts and the options of each kind.
pub async fn list(
    State(st): State<AppState>,
    Query(q): Query<ListQuery>,
) -> ApiResult<Json<Deployments>> {
    let v = st.settings.get(&st.pool, st.tenant_id).await?;
    let mut options = std::collections::BTreeMap::new();
    for kind in [db::APP, db::OS_UPDATE] {
        let (s, trial) = db::strategy(&st.pool, st.tenant_id, kind, &v).await?;
        options.insert(
            kind.into(),
            RolloutOptions {
                active: db::active(&s),
                trial_group: v.str(&format!("{}.trial_group", db::prefix(kind))),
                trial_group_found: trial.is_some(),
                trial_hours: s.trial_hours,
                trial_min_devices: s.trial_min_devices,
                ab_percent: s.ab_percent,
                ab_hours: s.ab_hours,
                require_promotion: s.require_promotion,
                stages: s.stages,
                spread_days: s.spread_days,
                max_failure_percent: s.max_failure_percent,
            },
        );
    }
    Ok(Json(Deployments {
        options,
        rollouts: db::list(&st.pool, st.tenant_id, q.kind.as_deref()).await?,
    }))
}

#[derive(Serialize)]
pub struct PromotedItem {
    rollout: Option<db::Row>,
}

/// `POST /api/v1/deployments/{kind}/{item}/promote`.
pub async fn promote(
    State(st): State<AppState>,
    Path((kind, item)): Path<(String, String)>,
) -> ApiResult<Json<PromotedItem>> {
    if kind != db::APP && kind != db::OS_UPDATE {
        return Err(ApiError::NotFound);
    }
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    if !db::promote(&mut tx, st.tenant_id, &kind, &item, &actor).await? {
        return Err(ApiError::Conflict(
            "no rollout for that item, or it was promoted already".into(),
        ));
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "deployment.promote",
        &format!("{kind}:{item}"),
        json!({}),
    )
    .await?;
    tx.commit().await?;
    round(&st, &kind).await.map_err(ApiError::Internal)?;
    Ok(Json(PromotedItem {
        rollout: db::list(&st.pool, st.tenant_id, Some(&kind))
            .await?
            .into_iter()
            .find(|r| r.item_id == item),
    }))
}

#[derive(Serialize)]
pub struct CompletedItem {
    kind: String,
    item_id: String,
    phase: &'static str,
    /// Device groups that got another policy version for it (apps only).
    groups_moved: usize,
}

/// `POST /api/v1/deployments/{kind}/{item}/rollout-now`: skip the remaining phases. An app
/// version then goes to every group whose rules allow it in this request (the app engine's
/// rollout runs at once); a Windows update to every approved device at its next scan.
pub async fn rollout_now(
    State(st): State<AppState>,
    Path((kind, item)): Path<(String, String)>,
) -> ApiResult<Json<CompletedItem>> {
    if kind != db::APP && kind != db::OS_UPDATE {
        return Err(ApiError::NotFound);
    }
    round(&st, &kind).await.map_err(ApiError::Internal)?;
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    if !db::complete_now(&mut tx, st.tenant_id, &kind, &item, &actor).await? {
        return Err(ApiError::Conflict(
            "halted, already everywhere, or not tracked (no deployment options set)".into(),
        ));
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "deployment.rollout_now",
        &format!("{kind}:{item}"),
        json!({}),
    )
    .await?;
    tx.commit().await?;
    let moved = if kind == db::APP {
        crate::app_updates::rollout(&st, Utc::now(), None, &actor)
            .await?
            .len()
    } else {
        0
    };
    Ok(Json(CompletedItem {
        kind,
        item_id: item,
        phase: "complete",
        groups_moved: moved,
    }))
}
