// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Device-side settings and group levels (PLAN.md, Device-side settings and group levels).
//!
//! The device-side settings of the registry (`Def::device`, the fields of `mdm.agent_config@1`)
//! are set for the tenant on the Settings page and can be overridden per device group. They reach
//! devices without any contract change: for each group the server keeps one *managed policy*
//! (`Settings: <group>`) holding a single `mdm.agent_config@1` setting with the fully resolved
//! values, signed and published like any policy and assigned to the group at priority 0, so a
//! policy an admin writes with its own `mdm.agent_config@1` at a higher priority still wins.

use crate::{policy, rbac, AppState};
use axum::{
    extract::{Path, State},
    Json,
};
use mdm_core::{
    envelope::{parse_payload, Envelope},
    policy::{PolicyVersion, Setting},
};
use mdm_db::{
    audit, devices, groups, policies,
    settings::{self as reg, Level, Override},
};
use mdm_http::{ApiError, ApiResult};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use uuid::Uuid;

/// Name of a group's managed policy.
fn policy_name(group: &str) -> String {
    format!("Settings: {group}")
}

async fn group_name(st: &AppState, group_id: Uuid) -> ApiResult<String> {
    groups::list(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .find(|g| g.id == group_id)
        .map(|g| g.name)
        .ok_or(ApiError::NotFound)
}

/// Bring one group's managed policy in line with the resolved values: create it the first time
/// something differs from the defaults, publish a new signed version when the value changed, and
/// keep it assigned to the group at priority 0.
pub async fn sync_group(st: &AppState, group_id: Uuid, actor: &str) -> ApiResult<()> {
    let values = reg::load(&st.pool, st.tenant_id).await?;
    let ov = reg::overrides(&st.pool, st.tenant_id, Some(group_id)).await?;
    let (value, changed) = reg::agent_config(&values, &ov);
    let mut conn = st.pool.acquire().await?;
    let existing = reg::managed_policy(&mut conn, st.tenant_id, group_id).await?;
    drop(conn);
    if existing.is_none() && !changed {
        return Ok(()); // nothing differs from the defaults: nothing new for the group or its devices
    }
    if st.signer.is_none() {
        return Err(ApiError::Unavailable(
            "device-side settings are delivered in a signed policy: the server needs MDM_KEK"
                .into(),
        ));
    }
    let policy_id = match &existing {
        Some(m) => m.policy_id,
        None => create_managed(st, group_id, actor).await?,
    };
    let mut tx = st.pool.begin().await?;
    lock_group(&mut tx, group_id).await?;
    let current = reg::managed_policy(&mut tx, st.tenant_id, group_id).await?;
    let assigned = policies::assignments(&mut tx, st.tenant_id, group_id).await?;
    let mut version = assigned
        .iter()
        .find(|a| a.policy_id == policy_id)
        .map(|a| a.version);
    let published_value = current.as_ref().map(|m| m.value.clone());
    if published_value.as_ref() != Some(&value) || version.is_none() {
        let setting: Setting = serde_json::from_value(json!({
            "type": reg::AGENT_CONFIG_TYPE,
            "value": value,
        }))
        .map_err(|e| ApiError::Internal(e.into()))?;
        let latest = policies::get(&st.pool, st.tenant_id, policy_id)
            .await?
            .and_then(|p| p.latest_version);
        let v = if published_value.as_ref() == Some(&value) && latest.is_some() {
            latest.unwrap_or_default()
        } else {
            policy::sign_policy_version(st, &mut tx, policy_id, vec![setting], actor)
                .await?
                .version
        };
        reg::store_managed_policy(&mut tx, st.tenant_id, group_id, policy_id, &value).await?;
        version = Some(v);
    }
    let version = version.unwrap_or_default();
    let mut items: Vec<(Uuid, i64, i32)> = assigned
        .iter()
        .filter(|a| a.policy_id != policy_id)
        .map(|a| (a.policy_id, a.version, a.priority))
        .collect();
    let unchanged = assigned
        .iter()
        .any(|a| a.policy_id == policy_id && a.version == version && a.priority == 0);
    if !unchanged {
        items.push((policy_id, version, 0));
        policy::sign_group_assignments(st, &mut tx, group_id, &items, actor).await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Create the group's managed policy (its own transaction, so the publish can read it).
async fn create_managed(st: &AppState, group_id: Uuid, actor: &str) -> ApiResult<Uuid> {
    let name = group_name(st, group_id).await?;
    let mut tx = st.pool.begin().await?;
    lock_group(&mut tx, group_id).await?;
    if let Some(m) = reg::managed_policy(&mut tx, st.tenant_id, group_id).await? {
        return Ok(m.policy_id); // made meanwhile by another request
    }
    let description = "Kept by the Settings page (Devices: agent timing). Change the values there.";
    let mut candidate = policy_name(&name);
    let mut n = 1;
    let p = loop {
        let mut sp = sqlx::Acquire::begin(&mut *tx).await?;
        match policies::create(&mut sp, st.tenant_id, &candidate, Some(description), actor).await {
            Ok(p) => {
                sp.commit().await?;
                break p;
            }
            Err(sqlx::Error::Database(e)) if e.is_unique_violation() && n < 20 => {
                sp.rollback().await?;
                n += 1;
                candidate = format!("{} ({n})", policy_name(&name));
            }
            Err(e) => return Err(e.into()),
        }
    };
    reg::store_managed_policy(&mut tx, st.tenant_id, group_id, p.id, &Value::Null).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        actor,
        "policy.create",
        &format!("policy:{}", p.id),
        json!({"name": candidate, "managed_by": "settings", "device_group_id": group_id}),
    )
    .await?;
    tx.commit().await?;
    Ok(p.id)
}

async fn lock_group(conn: &mut sqlx::PgConnection, group_id: Uuid) -> ApiResult<()> {
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended('settings_managed:' || $1::text, 0))",
    )
    .bind(group_id)
    .execute(conn)
    .await?;
    Ok(())
}

/// After a tenant-level change to device-side settings: every group.
pub async fn sync_all(st: &AppState, actor: &str) -> ApiResult<()> {
    for g in groups::list(&st.pool, st.tenant_id).await? {
        sync_group(st, g.id, actor).await?;
    }
    Ok(())
}

fn check_scope(group_id: Uuid) -> ApiResult<()> {
    match rbac::scope() {
        Some(groups) if !groups.contains(&group_id) => Err(ApiError::NotFound),
        _ => Ok(()),
    }
}

/// The admin policy whose `mdm.agent_config` wins over the managed one in this group, if any
/// (contract §5.3: highest priority, then lowest policy id; whole settings, not fields).
async fn winning_policy(
    st: &AppState,
    group_id: Uuid,
    managed: Option<Uuid>,
) -> ApiResult<Option<Value>> {
    let mut conn = st.pool.acquire().await?;
    let mut assigned = policies::assignments(&mut conn, st.tenant_id, group_id).await?;
    assigned.sort_by(|a, b| {
        b.priority
            .cmp(&a.priority)
            .then(a.policy_id.to_string().cmp(&b.policy_id.to_string()))
    });
    for a in assigned {
        let Some(row) = policies::version(&mut conn, st.tenant_id, a.policy_id, a.version).await?
        else {
            continue;
        };
        let Ok(env) = serde_json::from_value::<Envelope>(row.envelope.clone()) else {
            continue;
        };
        let Some(pv) = env
            .payload_bytes()
            .ok()
            .and_then(|b| parse_payload::<PolicyVersion>(&b).ok())
        else {
            continue;
        };
        if let Some(s) = pv
            .settings
            .iter()
            .find(|s| s.type_name() == "mdm.agent_config")
        {
            if Some(a.policy_id) == managed {
                return Ok(None);
            }
            return Ok(Some(json!({
                "policy_id": a.policy_id, "name": pv.name, "version": a.version,
                "priority": a.priority, "value": s.value,
            })));
        }
    }
    Ok(None)
}

async fn view(st: &AppState, group_id: Uuid) -> ApiResult<Value> {
    let name = group_name(st, group_id).await?;
    let values = reg::load(&st.pool, st.tenant_id).await?;
    let ov: Vec<Override> = reg::overrides(&st.pool, st.tenant_id, Some(group_id)).await?;
    let mut conn = st.pool.acquire().await?;
    let managed = reg::managed_policy(&mut conn, st.tenant_id, group_id).await?;
    drop(conn);
    let by_policy = winning_policy(st, group_id, managed.as_ref().map(|m| m.policy_id)).await?;
    let settings: Vec<Value> = reg::resolve_device(&values, &ov)
        .into_iter()
        .map(|(d, value, level)| {
            let (tenant_value, tenant_source) = values.effective(d);
            let o = ov.iter().find(|o| o.key == d.key);
            let mut out = d.describe();
            out["tenant_value"] = tenant_value;
            out["tenant_source"] = json!(tenant_source);
            out["override"] = json!(o);
            out["effective"] = value;
            out["level"] = json!(level);
            if let Some(p) = &by_policy {
                // An admin's policy replaces the whole setting; omitted fields keep the agent default.
                let field = d.device.unwrap_or(d.key);
                out["effective"] = p["value"]
                    .get(field)
                    .cloned()
                    .unwrap_or_else(|| d.default_value());
                out["level"] = json!("policy");
            }
            out["can_edit"] = json!(rbac::grants("setting.edit"));
            out
        })
        .collect();
    Ok(json!({
        "group": {"id": group_id, "name": name},
        "settings": settings,
        "managed_policy": managed.map(|m| json!({"policy_id": m.policy_id})),
        "set_by_policy": by_policy,
    }))
}

/// `GET /api/v1/settings/groups/{id}`: device-side settings for a group, with each value's level.
pub async fn get_group(
    State(st): State<AppState>,
    Path(group_id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    check_scope(group_id)?;
    Ok(Json(view(&st, group_id).await?))
}

#[derive(Deserialize)]
pub struct GroupPatch {
    /// key -> override value; `null` removes the override (the group uses the tenant value).
    values: Map<String, Value>,
}

/// `PATCH /api/v1/settings/groups/{id}`: set or remove a group's overrides, audited, then publish
/// the group's managed policy.
pub async fn patch_group(
    State(st): State<AppState>,
    Path(group_id): Path<Uuid>,
    Json(b): Json<GroupPatch>,
) -> ApiResult<Json<Value>> {
    check_scope(group_id)?;
    if b.values.is_empty() || b.values.len() > 50 {
        return Err(ApiError::BadRequest(
            "`values` must name 1 or more settings".into(),
        ));
    }
    group_name(&st, group_id).await?;
    if st.signer.is_none() {
        return Err(ApiError::Unavailable(
            "device-side settings are delivered in a signed policy: the server needs MDM_KEK"
                .into(),
        ));
    }
    let mut plan = Vec::new();
    for (key, raw) in &b.values {
        let d = reg::find(key)
            .filter(|d| d.device.is_some())
            .ok_or_else(|| ApiError::BadRequest(format!("`{key}` is not a device-side setting")))?;
        if !rbac::grants(d.edit.permission()) {
            return Err(ApiError::Forbidden {
                code: "forbidden",
                message: "your role does not allow changing this setting",
            });
        }
        let v = if raw.is_null() {
            None
        } else {
            Some(d.validate(raw).map_err(ApiError::BadRequest)?)
        };
        plan.push((d, v));
    }
    let actor = rbac::actor();
    let before = reg::overrides(&st.pool, st.tenant_id, Some(group_id)).await?;
    let mut tx = st.pool.begin().await?;
    for (d, v) in plan {
        let old = before
            .iter()
            .find(|o| o.key == d.key)
            .map(|o| o.value.clone());
        if old == v {
            continue;
        }
        let version =
            reg::store_override(&mut tx, st.tenant_id, group_id, d.key, v.as_ref(), &actor).await?;
        audit::append(
            &mut tx,
            st.tenant_id,
            &actor,
            "setting.override_changed",
            &format!("device_group:{group_id}"),
            json!({"key": d.key, "old": old, "new": v, "version": version}),
        )
        .await?;
    }
    tx.commit().await?;
    sync_group(&st, group_id, &actor).await?;
    Ok(Json(view(&st, group_id).await?))
}

/// `GET /api/v1/settings/devices/{id}`: the device-side values a device gets, and where each comes from.
pub async fn get_device(
    State(st): State<AppState>,
    Path(device_id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    let dev = devices::get(&st.pool, st.tenant_id, device_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if let Some(scope) = rbac::scope() {
        if !dev.device_group_id.is_some_and(|g| scope.contains(&g)) {
            return Err(ApiError::NotFound);
        }
    }
    let mut out = match dev.device_group_id {
        Some(g) => view(&st, g).await?,
        None => {
            // Not in a group: no policy reaches it, so the agent uses its own defaults.
            let settings: Vec<Value> = reg::device_settings()
                .map(|d| {
                    let mut o = d.describe();
                    o["effective"] = d.default_value();
                    o["level"] = json!(Level::Default);
                    o
                })
                .collect();
            json!({"group": null, "settings": settings})
        }
    };
    out["device"] = json!({"id": dev.id, "hostname": dev.hostname, "platform": dev.platform});
    Ok(Json(out))
}
