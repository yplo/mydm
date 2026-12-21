// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Compliance actions (docs/design/compliance-configuration.md, "Actions when a device isn't
//! compliant"): per device group, steps that run once a device has been non-compliant for a
//! while (tell the user, quarantine it, lock it), quarantine by hand, and the lookups network
//! access control systems (RADIUS servers, NAC products) make to put quarantined devices in
//! their own network.
//!
//! - `GET /api/v1/compliance/actions`: plans and devices non-compliant or quarantined now.
//! - `POST /api/v1/compliance/actions/run`: one round now (the engine runs every 5 minutes).
//! - `GET|PUT|DELETE /api/v1/device-groups/{id}/compliance-actions`: a group's plan.
//! - `POST|DELETE /api/v1/devices/{id}/quarantine`: quarantine or release by hand.
//! - `GET /api/v1/nac/lookup?mac=|cert_sha256=|serial=`: access for one device (`allow`,
//!   `quarantine` or `unknown`), and `GET /api/v1/nac/quarantined`: every quarantined device
//!   with its MAC addresses, for systems that sync a list.
//!
//! MyDM talks to no network equipment itself (offline first, one container): the RADIUS server
//! or NAC asks. Notify and lock are the ordinary signed `message` and `lock` commands, so older
//! agents need nothing new. Devices that report no compliance are never acted on (rule 5).

use crate::answers::Items;
use crate::AppState;
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use chrono::{DateTime, Duration, Utc};
use mdm_core::policy::CommandType;
use mdm_db::{audit, compliance_actions as db, devices};
use mdm_http::{check_len, ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

/// Longest wait a step may have (one year).
const MAX_AFTER_HOURS: u32 = 8760;
const MAX_STEPS: usize = 10;
/// How long a notify or lock command waits for an offline device.
const COMMAND_TTL: i64 = 7 * 86400;
/// The engine's interval.
const ROUND: std::time::Duration = std::time::Duration::from_secs(300);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Notify,
    Quarantine,
    Lock,
    /// Android: suspend the work apps until the device is compliant again (other platforms:
    /// the step is skipped and recorded as such).
    PauseWorkApps,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Step {
    /// Hours after the device was first seen non-compliant (0 = at once).
    pub after_hours: u32,
    pub action: Action,
    /// Notify: the text the user sees (default: a plain sentence).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Quarantine: the network (VLAN name or ID) the RADIUS server or NAC should use; absent =
    /// its own quarantine network.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vlan: Option<String>,
}

fn valid_vlan(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 64
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
}

/// Checks a plan's steps; returns them sorted by wait.
pub fn validate(steps: &[Step]) -> Result<Vec<Step>, String> {
    if steps.is_empty() || steps.len() > MAX_STEPS {
        return Err(format!("a plan has 1 to {MAX_STEPS} steps"));
    }
    for s in steps {
        if s.after_hours > MAX_AFTER_HOURS {
            return Err(format!(
                "`after_hours` is at most {MAX_AFTER_HOURS} (a year)"
            ));
        }
        if let Some(m) = &s.message {
            if s.action != Action::Notify || m.chars().count() > 1000 {
                return Err("`message` belongs to notify steps, at most 1000 characters".into());
            }
        }
        if let Some(v) = &s.vlan {
            if s.action != Action::Quarantine || !valid_vlan(v) {
                return Err(
                    "`vlan` belongs to quarantine steps: up to 64 letters, digits, `.`, `_` or `-`"
                        .into(),
                );
            }
        }
    }
    let mut out = steps.to_vec();
    out.sort_by_key(|s| s.after_hours);
    Ok(out)
}

fn steps_of(v: &Value) -> Vec<Step> {
    serde_json::from_value(v.clone()).unwrap_or_default()
}

fn done_of(v: Option<&Value>) -> Vec<usize> {
    v.and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default()
}

/// What one round did.
#[derive(Debug, Default, Serialize)]
pub struct Round {
    pub notified: u32,
    pub quarantined: u32,
    pub apps_paused: u32,
    pub apps_resumed: u32,
    pub locked: u32,
    pub released: u32,
    pub failed: u32,
}

/// One round over the tenant's devices (see the module docs).
pub async fn run_once(st: &AppState, actor: &str) -> ApiResult<Round> {
    let now = Utc::now();
    let mut r = Round::default();
    for c in db::candidates(&st.pool, st.tenant_id).await? {
        match c.verdict.as_deref() {
            Some("non_compliant") => {
                let since = c.since.unwrap_or(now);
                if c.since.is_none() {
                    let mut tx = st.pool.begin().await?;
                    db::mark_since(&mut tx, st.tenant_id, c.device_id, since).await?;
                    audit::append(
                        &mut tx,
                        st.tenant_id,
                        actor,
                        "compliance.non_compliant",
                        &format!("device:{}", c.device_id),
                        json!({"since": since}),
                    )
                    .await?;
                    tx.commit().await?;
                }
                if c.plan_enabled != Some(true) {
                    continue;
                }
                let steps = c.steps.as_ref().map(steps_of).unwrap_or_default();
                let done = done_of(c.steps_done.as_ref());
                for (i, step) in steps.iter().enumerate() {
                    if done.contains(&i) || now < since + Duration::hours(step.after_hours as i64) {
                        continue;
                    }
                    match carry_out(st, actor, c.device_id, &c.platform, i, step, since).await {
                        Ok(()) => match step.action {
                            Action::Notify => r.notified += 1,
                            Action::Quarantine => r.quarantined += 1,
                            Action::Lock => r.locked += 1,
                            Action::PauseWorkApps if c.platform == "android" => r.apps_paused += 1,
                            Action::PauseWorkApps => {}
                        },
                        Err(e) => {
                            r.failed += 1;
                            tracing::warn!(device = %c.device_id, step = i, error = ?e,
                                "compliance action failed; retried next round");
                        }
                    }
                }
            }
            Some("compliant") if c.has_row => {
                let mut tx = st.pool.begin().await?;
                let was_quarantined = c.quarantined_at.is_some();
                let resumed = if c.apps_paused_at.is_some() {
                    let cmd = crate::policy::issue_command(
                        st,
                        &mut tx,
                        c.device_id,
                        CommandType::PauseWorkApps,
                        &json!({"paused": false}),
                        COMMAND_TTL,
                    )
                    .await?;
                    db::set_apps_paused(&mut tx, c.device_id, None).await?;
                    r.apps_resumed += 1;
                    Some(cmd.id)
                } else {
                    None
                };
                if c.quarantine_source.as_deref() == Some("manual") {
                    // Compliant again, but a quarantine set by hand stays until released.
                    sqlx::query(
                        "UPDATE device_noncompliance SET since = NULL, steps_done = '[]', updated_at = now()
                          WHERE device_id = $1",
                    )
                    .bind(c.device_id)
                    .execute(&mut *tx)
                    .await?;
                } else {
                    db::clear(&mut tx, st.tenant_id, c.device_id).await?;
                    if was_quarantined {
                        r.released += 1;
                    }
                }
                audit::append(
                    &mut tx,
                    st.tenant_id,
                    actor,
                    "compliance.compliant_again",
                    &format!("device:{}", c.device_id),
                    json!({"since": c.since, "released": was_quarantined
                            && c.quarantine_source.as_deref() != Some("manual"),
                           "apps_resumed_command": resumed}),
                )
                .await?;
                tx.commit().await?;
            }
            // Nothing reported: neither count on nor release (rule 5).
            _ => {}
        }
    }
    Ok(r)
}

async fn carry_out(
    st: &AppState,
    actor: &str,
    device_id: Uuid,
    platform: &str,
    i: usize,
    step: &Step,
    since: DateTime<Utc>,
) -> ApiResult<()> {
    let mut tx = st.pool.begin().await?;
    let mut detail = json!({"step": i, "action": step.action, "after_hours": step.after_hours,
                            "since": since});
    match step.action {
        Action::Notify => {
            let body = step.message.clone().unwrap_or_else(|| {
                "This device doesn't meet your organisation's security requirements. \
                 Open the MyDM app to see what to fix, or contact IT."
                    .into()
            });
            let c = crate::policy::issue_command(
                st,
                &mut tx,
                device_id,
                CommandType::Message,
                &json!({"title": "Device not compliant", "body": body}),
                COMMAND_TTL,
            )
            .await?;
            detail["command_id"] = json!(c.id);
        }
        Action::Lock => {
            let c = crate::policy::issue_command(
                st,
                &mut tx,
                device_id,
                CommandType::Lock,
                &json!({}),
                COMMAND_TTL,
            )
            .await?;
            detail["command_id"] = json!(c.id);
        }
        Action::PauseWorkApps if platform != "android" => {
            detail["skipped"] = json!("work apps are paused on Android only");
        }
        Action::PauseWorkApps => {
            let c = crate::policy::issue_command(
                st,
                &mut tx,
                device_id,
                CommandType::PauseWorkApps,
                &json!({"paused": true}),
                COMMAND_TTL,
            )
            .await?;
            db::set_apps_paused(&mut tx, device_id, Some(Utc::now())).await?;
            detail["command_id"] = json!(c.id);
        }
        Action::Quarantine => {
            db::quarantine(
                &mut tx,
                st.tenant_id,
                device_id,
                step.vlan.as_deref(),
                "plan",
                Some("not compliant"),
            )
            .await?;
            detail["vlan"] = json!(step.vlan);
        }
    }
    db::step_done(&mut tx, device_id, i).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        actor,
        "compliance.action",
        &format!("device:{device_id}"),
        detail,
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

/// The engine: a round every 5 minutes.
pub fn spawn(st: AppState) {
    tokio::spawn(async move {
        let mut every = tokio::time::interval(ROUND);
        loop {
            every.tick().await;
            if let Err(e) = run_once(&st, "system").await {
                tracing::warn!(error = ?e, "compliance actions round failed");
            }
        }
    });
}

fn in_scope(group: Option<Uuid>) -> bool {
    match crate::rbac::scope() {
        None => true,
        Some(gs) => group.is_some_and(|g| gs.contains(&g)),
    }
}

#[derive(Serialize)]
pub struct ActionsOverview {
    plans: Vec<db::Plan>,
    /// Devices that are non-compliant or quarantined.
    devices: Vec<db::State>,
}

/// `GET /api/v1/compliance/actions`
pub async fn list(State(st): State<AppState>) -> ApiResult<Json<ActionsOverview>> {
    let scope = crate::rbac::scope();
    let plans: Vec<db::Plan> = db::plans(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .filter(|p| in_scope(Some(p.device_group_id)))
        .collect();
    let devices = db::states(&st.pool, st.tenant_id, scope.as_deref(), false).await?;
    Ok(Json(ActionsOverview { plans, devices }))
}

/// `POST /api/v1/compliance/actions/run`
pub async fn run_now(State(st): State<AppState>) -> ApiResult<Json<Round>> {
    if crate::rbac::scope().is_some() {
        return Err(ApiError::Forbidden {
            code: "forbidden",
            message: "a round acts on every group; a caller limited to some groups can't run it",
        });
    }
    Ok(Json(run_once(&st, &crate::rbac::actor()).await?))
}

/// `GET /api/v1/device-groups/{id}/compliance-actions`
pub async fn get_plan(
    State(st): State<AppState>,
    Path(group): Path<Uuid>,
) -> ApiResult<Json<db::Plan>> {
    db::plan(&st.pool, st.tenant_id, group)
        .await?
        .map(Json)
        .ok_or(ApiError::NotFound)
}

#[derive(Deserialize)]
pub struct PlanBody {
    #[serde(default = "yes")]
    enabled: bool,
    steps: Vec<Step>,
}
fn yes() -> bool {
    true
}

/// `PUT /api/v1/device-groups/{id}/compliance-actions`. A plan with a lock step also needs
/// `device.command`, since it sends lock commands on the caller's behalf.
pub async fn put_plan(
    State(st): State<AppState>,
    Path(group): Path<Uuid>,
    Json(b): Json<PlanBody>,
) -> ApiResult<Json<db::Plan>> {
    let steps = validate(&b.steps).map_err(ApiError::BadRequest)?;
    if steps.iter().any(|s| s.action != Action::Quarantine)
        && !crate::rbac::grants("device.command")
    {
        return Err(ApiError::Forbidden {
            code: "forbidden",
            message:
                "notify, lock and pause steps send commands to devices: your role needs device.command",
        });
    }
    if steps.iter().any(|s| s.action != Action::Quarantine) {
        crate::policy::signer(&st)?;
    }
    let actor = crate::rbac::actor();
    let steps_v = serde_json::to_value(&steps).map_err(|e| ApiError::Internal(e.into()))?;
    let mut tx = st.pool.begin().await?;
    if !mdm_db::groups::exists(&mut tx, st.tenant_id, group).await? {
        return Err(ApiError::NotFound);
    }
    let p = db::put_plan(&mut tx, st.tenant_id, group, b.enabled, &steps_v, &actor).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "compliance.actions_set",
        &format!("device_group:{group}"),
        json!({"enabled": b.enabled, "steps": steps_v}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(p))
}

/// `DELETE /api/v1/device-groups/{id}/compliance-actions`: no more steps for the group's
/// devices (quarantines already made stay until the device is compliant or released).
pub async fn delete_plan(
    State(st): State<AppState>,
    Path(group): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    if !db::delete_plan(&mut tx, st.tenant_id, group).await? {
        return Err(ApiError::NotFound);
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "compliance.actions_removed",
        &format!("device_group:{group}"),
        json!({}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, Default)]
pub struct QuarantineBody {
    #[serde(default)]
    vlan: Option<String>,
    #[serde(default)]
    reason: Option<String>,
}

/// `POST /api/v1/devices/{id}/quarantine`: quarantine by hand (released only by hand).
pub async fn quarantine(
    State(st): State<AppState>,
    Path(device_id): Path<Uuid>,
    body: Option<Json<QuarantineBody>>,
) -> ApiResult<Json<db::State>> {
    let b = body.map(|Json(b)| b).unwrap_or_default();
    if b.vlan.as_deref().is_some_and(|v| !valid_vlan(v)) {
        return Err(ApiError::BadRequest(
            "`vlan`: up to 64 letters, digits, `.`, `_` or `-`".into(),
        ));
    }
    check_len("reason", b.reason.as_deref(), 500)?;
    let d = devices::get(&st.pool, st.tenant_id, device_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if d.status == "retired" {
        return Err(ApiError::Conflict("device is retired".into()));
    }
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    db::quarantine(
        &mut tx,
        st.tenant_id,
        device_id,
        b.vlan.as_deref(),
        "manual",
        b.reason.as_deref(),
    )
    .await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "device.quarantined",
        &format!("device:{device_id}"),
        json!({"vlan": b.vlan, "reason": b.reason}),
    )
    .await?;
    tx.commit().await?;
    db::state(&st.pool, st.tenant_id, device_id)
        .await?
        .map(Json)
        .ok_or(ApiError::NotFound)
}

/// `DELETE /api/v1/devices/{id}/quarantine`: release. A device still non-compliant stays
/// counted, and a plan's quarantine step that already ran doesn't run again until the device
/// has been compliant once.
pub async fn release(
    State(st): State<AppState>,
    Path(device_id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    if !db::release(&mut tx, st.tenant_id, device_id).await? {
        return Err(ApiError::NotFound);
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "device.quarantine_released",
        &format!("device:{device_id}"),
        json!({}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct LookupQuery {
    #[serde(default)]
    mac: Option<String>,
    #[serde(default)]
    cert_sha256: Option<String>,
    #[serde(default)]
    serial: Option<String>,
}

/// What a RADIUS server or NAC needs to know; only the first two fields for an unknown device.
#[derive(Default, Serialize)]
pub struct NacAnswer {
    found: bool,
    /// `allow`, `quarantine` or `unknown`.
    access: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hostname: Option<Option<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    platform: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    compliance: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    non_compliant_since: Option<Option<DateTime<Utc>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    quarantined: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vlan: Option<Option<String>>,
}

/// `GET /api/v1/nac/lookup`: what a RADIUS server or NAC should do with a device. `access` is
/// `quarantine` (with `vlan` when the plan names one), `allow` (known, not quarantined, also
/// when it reports no compliance) or `unknown` (not a managed device: the NAC's own rule).
pub async fn lookup(
    State(st): State<AppState>,
    Query(q): Query<LookupQuery>,
) -> ApiResult<Json<NacAnswer>> {
    let mac = match q.mac.as_deref() {
        Some(m) => Some(
            db::normalise_mac(m)
                .ok_or_else(|| ApiError::BadRequest("`mac` is not a MAC address".into()))?,
        ),
        None => None,
    };
    let cert = match q.cert_sha256.as_deref() {
        Some(c) => {
            let c = c.replace(':', "").to_ascii_lowercase();
            if c.len() != 64 || !c.chars().all(|x| x.is_ascii_hexdigit()) {
                return Err(ApiError::BadRequest(
                    "`cert_sha256` is 64 hex digits".into(),
                ));
            }
            Some(c)
        }
        None => None,
    };
    check_len("serial", q.serial.as_deref(), 200)?;
    if mac.is_none() && cert.is_none() && q.serial.is_none() {
        return Err(ApiError::BadRequest(
            "give `mac`, `cert_sha256` or `serial`".into(),
        ));
    }
    let found = db::lookup(
        &st.pool,
        st.tenant_id,
        mac.as_deref(),
        cert.as_deref(),
        // Many PCs share a placeholder: it must never name one of them.
        q.serial
            .as_deref()
            .map(str::trim)
            .filter(|s| mdm_db::devices::meaningful_serial(s)),
    )
    .await?;
    let mut hit = None;
    for (id, compliance) in found {
        let d = devices::get(&st.pool, st.tenant_id, id).await?;
        if let Some(d) = d.filter(|d| in_scope(d.device_group_id)) {
            hit = Some((d, compliance));
            break;
        }
    }
    let Some((d, compliance)) = hit else {
        return Ok(Json(NacAnswer {
            found: false,
            access: "unknown",
            ..Default::default()
        }));
    };
    let state = db::state(&st.pool, st.tenant_id, d.id).await?;
    let quarantined = state.as_ref().is_some_and(|s| s.quarantined_at.is_some());
    Ok(Json(NacAnswer {
        found: true,
        access: if quarantined { "quarantine" } else { "allow" },
        device_id: Some(d.id),
        hostname: Some(d.hostname),
        platform: Some(d.platform),
        compliance: Some(compliance.unwrap_or_else(|| "unknown".into())),
        non_compliant_since: Some(state.as_ref().and_then(|s| s.since)),
        quarantined: Some(quarantined),
        vlan: Some(state.and_then(|s| s.quarantine_vlan)),
    }))
}

#[derive(Serialize)]
pub struct QuarantinedDevice {
    device_id: Uuid,
    hostname: Option<String>,
    serial: Option<String>,
    platform: String,
    quarantined_at: Option<DateTime<Utc>>,
    vlan: Option<String>,
    source: Option<String>,
    /// Its network cards' addresses, as `aa:bb:cc:dd:ee:ff`.
    macs: Vec<String>,
    /// SHA-256 of its valid certificates.
    cert_sha256: Vec<String>,
}

/// `GET /api/v1/nac/quarantined`: every quarantined device with the MAC addresses its inventory
/// lists (normalised `aa:bb:cc:dd:ee:ff`) and its live certificates' SHA-256.
pub async fn quarantined(State(st): State<AppState>) -> ApiResult<Json<Items<QuarantinedDevice>>> {
    let scope = crate::rbac::scope();
    let states = db::states(&st.pool, st.tenant_id, scope.as_deref(), true).await?;
    let mut items = vec![];
    for s in states {
        let macs: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT lower(regexp_replace(x->>'mac', '[^0-9A-Fa-f]', '', 'g'))
               FROM device_inventory i, jsonb_array_elements(coalesce(i.data->'interfaces', '[]')) x
              WHERE i.device_id = $1 AND i.section = 'network'",
        )
        .bind(s.device_id)
        .fetch_all(&st.pool)
        .await?;
        let macs: Vec<String> = macs
            .iter()
            .filter_map(|m| db::normalise_mac(m))
            .map(|m| {
                m.as_bytes()
                    .chunks(2)
                    .map(|c| String::from_utf8_lossy(c).into_owned())
                    .collect::<Vec<_>>()
                    .join(":")
            })
            .collect();
        let certs: Vec<String> = sqlx::query_scalar(
            "SELECT sha256 FROM issued_certs
              WHERE tenant_id = $1 AND (device_id = $2 OR network_device_id = $2)
                AND revoked_at IS NULL AND not_after > now()",
        )
        .bind(st.tenant_id)
        .bind(s.device_id)
        .fetch_all(&st.pool)
        .await?;
        items.push(QuarantinedDevice {
            device_id: s.device_id,
            hostname: s.hostname,
            serial: s.serial,
            platform: s.platform,
            quarantined_at: s.quarantined_at,
            vlan: s.quarantine_vlan,
            source: s.quarantine_source,
            macs,
            cert_sha256: certs,
        });
    }
    Ok(Json(Items { items }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steps_are_checked_and_sorted() {
        let s = |h, a, m: Option<&str>, v: Option<&str>| Step {
            after_hours: h,
            action: a,
            message: m.map(str::to_string),
            vlan: v.map(str::to_string),
        };
        let ok = validate(&[
            s(72, Action::Quarantine, None, Some("quarantine-99")),
            s(0, Action::Notify, Some("Update now"), None),
            s(168, Action::Lock, None, None),
        ])
        .unwrap();
        assert_eq!(
            ok.iter().map(|s| s.after_hours).collect::<Vec<_>>(),
            [0, 72, 168]
        );
        assert!(validate(&[]).is_err());
        assert!(validate(&[s(9000, Action::Lock, None, None)]).is_err());
        assert!(validate(&[s(0, Action::Lock, Some("x"), None)]).is_err());
        assert!(validate(&[s(0, Action::Notify, None, Some("v1"))]).is_err());
        assert!(validate(&[s(0, Action::Quarantine, None, Some("bad vlan"))]).is_err());
        assert!(
            serde_json::from_value::<Step>(json!({"after_hours": 1, "action": "wipe"})).is_err()
        );
    }
}
