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
//!
//! The same policy carries `windows.update_source@1` when the Settings page chooses a Windows
//! Update server ([`crate::windows_update`]), and `windows.code_signing_trust@1` once MyDM has a
//! code-signing certificate ([`crate::codesign::device_trust`]) and
//! `windows.untrusted_certificates@1` for revoked CAs that are blocked
//! ([`crate::codesign_block::device_block`]).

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
use serde::{Deserialize, Serialize};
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

/// What a group's managed policy holds, as stored beside it: the `mdm.agent_config@1` value alone,
/// or with the Windows Update server, the code-signing trust and the blocked CAs next to it.
fn content(
    agent: Value,
    update_source: Option<&Value>,
    trust: Option<&Value>,
    blocked: Option<&Value>,
) -> Value {
    if update_source.is_none() && trust.is_none() && blocked.is_none() {
        return agent;
    }
    let mut v = json!({"agent_config": agent});
    if let Some(u) = update_source {
        v["update_source"] = u.clone();
    }
    if let Some(t) = trust {
        v["code_signing_trust"] = t.clone();
    }
    if let Some(b) = blocked {
        v["untrusted_certificates"] = b.clone();
    }
    v
}

/// Whether a group's managed policy tells devices to trust or to refuse certificates.
pub async fn carries_trust(st: &AppState, group_id: Uuid) -> ApiResult<bool> {
    let mut conn = st.pool.acquire().await?;
    let stored = reg::managed_policy(&mut conn, st.tenant_id, group_id).await?;
    Ok(stored.is_some_and(|m| {
        ["code_signing_trust", "untrusted_certificates"]
            .iter()
            .any(|k| m.value.get(k).is_some())
    }))
}

/// The Windows Update server to deliver. With the choice incomplete (its address went missing),
/// what the group has stays.
fn update_source(
    st: &AppState,
    values: &reg::Values,
    stored: Option<&reg::ManagedPolicy>,
) -> Option<Value> {
    match crate::windows_update::from_settings(st, values) {
        Ok(v) => v,
        Err(_) => stored.and_then(|m| m.value.get("update_source").cloned()),
    }
}

/// Whether a group's managed policy lacks what the settings say, or isn't assigned.
pub async fn behind(st: &AppState, group_id: Uuid, values: &reg::Values) -> ApiResult<bool> {
    let ov = reg::overrides(&st.pool, st.tenant_id, Some(group_id)).await?;
    let (agent, _) = reg::agent_config(values, &ov);
    let mut conn = st.pool.acquire().await?;
    let stored = reg::managed_policy(&mut conn, st.tenant_id, group_id).await?;
    drop(conn);
    let source = update_source(st, values, stored.as_ref());
    let trust = crate::codesign::device_trust(st, values).await?;
    let blocked = crate::codesign_block::device_block(st).await?;
    let want = content(agent, source.as_ref(), trust.as_ref(), blocked.as_ref());
    Ok(stored.map(|m| m.value) != Some(want))
}

/// Bring one group's managed policy in line with the resolved values: create it the first time
/// something differs from the defaults, publish a new signed version when the value changed, and
/// keep it assigned to the group at priority 0.
pub async fn sync_group(st: &AppState, group_id: Uuid, actor: &str) -> ApiResult<()> {
    let values = reg::load(&st.pool, st.tenant_id).await?;
    let ov = reg::overrides(&st.pool, st.tenant_id, Some(group_id)).await?;
    let (agent, changed) = reg::agent_config(&values, &ov);
    let mut conn = st.pool.acquire().await?;
    let existing = reg::managed_policy(&mut conn, st.tenant_id, group_id).await?;
    drop(conn);
    let source = update_source(st, &values, existing.as_ref());
    let trust = crate::codesign::device_trust(st, &values).await?;
    let blocked = crate::codesign_block::device_block(st).await?;
    let value = content(
        agent.clone(),
        source.as_ref(),
        trust.as_ref(),
        blocked.as_ref(),
    );
    if existing.is_none() && !changed && source.is_none() && trust.is_none() && blocked.is_none() {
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
        let mut items = vec![json!({"type": reg::AGENT_CONFIG_TYPE, "value": agent})];
        if let Some(u) = &source {
            items.push(json!({
                "type": crate::windows_update::SETTING_TYPE,
                "value": u,
                "platforms": ["windows"],
            }));
        }
        if let Some(t) = &trust {
            items.push(json!({
                "type": crate::codesign::TRUST_SETTING_TYPE,
                "value": t,
                "platforms": ["windows"],
            }));
        }
        if let Some(b) = &blocked {
            items.push(json!({
                "type": crate::codesign_block::SETTING_TYPE,
                "value": b,
                "platforms": ["windows"],
            }));
        }
        let settings: Vec<Setting> =
            serde_json::from_value(json!(items)).map_err(|e| ApiError::Internal(e.into()))?;
        let latest = policies::get(&st.pool, st.tenant_id, policy_id)
            .await?
            .and_then(|p| p.latest_version);
        let v = if published_value.as_ref() == Some(&value) && latest.is_some() {
            latest.unwrap_or_default()
        } else {
            policy::sign_policy_version(st, &mut tx, policy_id, settings, actor)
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
    let description =
        "Kept by the Settings page (agent timing, Windows Update server, code signing, blocked certificate authorities). Change the values there.";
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

/// The admin's own policy that carries `mdm.agent_config@1` for the group, winning over the
/// managed one.
#[derive(Serialize)]
pub struct SetByPolicy {
    pub policy_id: Uuid,
    pub name: String,
    pub version: i64,
    pub priority: i32,
    pub value: Value,
}

/// Where a device-side value comes from.
#[derive(Serialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum ShownLevel {
    Default,
    Tenant,
    Environment,
    Group,
    /// An admin's own `mdm.agent_config@1` policy.
    Policy,
}

impl From<Level> for ShownLevel {
    fn from(l: Level) -> Self {
        match l {
            Level::Default => Self::Default,
            Level::Tenant => Self::Tenant,
            Level::Environment => Self::Environment,
            Level::Group => Self::Group,
        }
    }
}

/// A device-side setting for a group (or a device without one: only the default).
#[derive(Serialize)]
pub struct GroupSetting {
    #[serde(flatten)]
    pub def: reg::Description,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant_value: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant_source: Option<reg::Source>,
    /// The group's override; `null` when there is none.
    #[serde(rename = "override", skip_serializing_if = "Option::is_none")]
    pub override_: Option<Option<Override>>,
    pub effective: Value,
    pub level: ShownLevel,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub can_edit: Option<bool>,
}

/// A device group by id and name.
#[derive(Serialize)]
pub struct GroupRef {
    pub id: Uuid,
    pub name: String,
}

/// The policy MyDM keeps for the group's device-side settings.
#[derive(Serialize)]
pub struct ManagedRef {
    pub policy_id: Uuid,
}

/// The device a view is for.
#[derive(Serialize)]
pub struct DeviceRef {
    pub id: Uuid,
    pub hostname: Option<String>,
    pub platform: String,
}

/// Device-side settings of a group, or of a device (`device`; `group` is `null` outside a group).
#[derive(Serialize)]
pub struct GroupView {
    pub group: Option<GroupRef>,
    pub settings: Vec<GroupSetting>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub managed_policy: Option<Option<ManagedRef>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub set_by_policy: Option<Option<SetByPolicy>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device: Option<DeviceRef>,
}

/// The admin policy whose `mdm.agent_config` wins over the managed one in this group, if any
/// (contract §5.3: highest priority, then lowest policy id; whole settings, not fields).
async fn winning_policy(
    st: &AppState,
    group_id: Uuid,
    managed: Option<Uuid>,
) -> ApiResult<Option<SetByPolicy>> {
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
            return Ok(Some(SetByPolicy {
                policy_id: a.policy_id,
                name: pv.name,
                version: a.version,
                priority: a.priority,
                value: s.value.clone(),
            }));
        }
    }
    Ok(None)
}

async fn view(st: &AppState, group_id: Uuid) -> ApiResult<GroupView> {
    let name = group_name(st, group_id).await?;
    let values = reg::load(&st.pool, st.tenant_id).await?;
    let ov: Vec<Override> = reg::overrides(&st.pool, st.tenant_id, Some(group_id)).await?;
    let mut conn = st.pool.acquire().await?;
    let managed = reg::managed_policy(&mut conn, st.tenant_id, group_id).await?;
    drop(conn);
    let by_policy = winning_policy(st, group_id, managed.as_ref().map(|m| m.policy_id)).await?;
    let settings: Vec<GroupSetting> = reg::resolve_device(&values, &ov)
        .into_iter()
        .map(|(d, value, level)| {
            let (tenant_value, tenant_source) = values.effective(d);
            let o = ov.iter().find(|o| o.key == d.key);
            let (effective, level) = match &by_policy {
                // An admin's policy replaces the whole setting; omitted fields keep the agent default.
                Some(p) => (
                    p.value
                        .get(d.device.unwrap_or(d.key))
                        .cloned()
                        .unwrap_or_else(|| d.default_value()),
                    ShownLevel::Policy,
                ),
                None => (value, level.into()),
            };
            GroupSetting {
                def: d.describe(),
                tenant_value: Some(tenant_value),
                tenant_source: Some(tenant_source),
                override_: Some(o.cloned()),
                effective,
                level,
                can_edit: Some(rbac::grants("setting.edit")),
            }
        })
        .collect();
    Ok(GroupView {
        group: Some(GroupRef { id: group_id, name }),
        settings,
        managed_policy: Some(managed.map(|m| ManagedRef {
            policy_id: m.policy_id,
        })),
        set_by_policy: Some(by_policy),
        device: None,
    })
}

/// `GET /api/v1/settings/groups/{id}`: device-side settings for a group, with each value's level.
pub async fn get_group(
    State(st): State<AppState>,
    Path(group_id): Path<Uuid>,
) -> ApiResult<Json<GroupView>> {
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
) -> ApiResult<Json<GroupView>> {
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
) -> ApiResult<Json<GroupView>> {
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
            let settings: Vec<GroupSetting> = reg::device_settings()
                .map(|d| GroupSetting {
                    def: d.describe(),
                    tenant_value: None,
                    tenant_source: None,
                    override_: None,
                    effective: d.default_value(),
                    level: ShownLevel::Default,
                    can_edit: None,
                })
                .collect();
            GroupView {
                group: None,
                settings,
                managed_policy: None,
                set_by_policy: None,
                device: None,
            }
        }
    };
    out.device = Some(DeviceRef {
        id: dev.id,
        hostname: dev.hostname,
        platform: dev.platform,
    });
    Ok(Json(out))
}
