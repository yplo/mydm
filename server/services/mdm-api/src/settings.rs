// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `/api/v1/settings`: global server settings, including the console's own sign-in settings
//! (PLAN.md, Configurable settings -> Global server settings page).
//!
//! The registry, validation and storage are in [`mdm_db::settings`]. This module adds RBAC per
//! setting (`setting.edit` or `setting.edit_security`), KEK sealing of secret settings, the audit
//! entries, the read-only view of the configuration that stays in the environment, and the public
//! branding endpoint for the sign-in page.

use crate::answers::Items;
use crate::{key_approval, role_approval};
use crate::{rbac, AppState};
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use chrono::{DateTime, Utc};
use mdm_db::{
    audit,
    settings::{self as reg, Change, Source, Values},
};
use mdm_http::{page_limit, ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

/// The tenant's effective settings (cached for [`reg::CACHE_TTL`]).
pub async fn values(st: &AppState) -> ApiResult<std::sync::Arc<Values>> {
    Ok(st.settings.get(&st.pool, st.tenant_id).await?)
}

/// Open a secret setting with the KEK (for the services that use it). `None` when unset.
pub async fn secret(st: &AppState, key: &str) -> ApiResult<Option<String>> {
    let v = values(st).await?;
    let Some(sealed) = v.sealed(key) else {
        return Ok(None);
    };
    let kek = &st
        .signer
        .as_ref()
        .ok_or_else(|| ApiError::Unavailable("MDM_KEK is not set".into()))?
        .kek;
    let plain = kek
        .open(&reg::secret_aad(st.tenant_id, key), sealed)
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("opening setting {key}: {e}")))?;
    Ok(Some(
        String::from_utf8(plain).map_err(|e| ApiError::Internal(e.into()))?,
    ))
}

/// A setting with its effective value and where that comes from.
#[derive(Serialize)]
pub struct SettingView {
    #[serde(flatten)]
    pub def: reg::Description,
    pub value: Value,
    pub source: Source,
    pub version: i32,
    pub updated_by: Option<String>,
    pub updated_at: Option<DateTime<Utc>>,
    pub can_edit: bool,
    /// Secret settings only: whether a value is stored (it is never shown).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub set: Option<bool>,
}

/// A configuration value that stays in the environment, shown read-only.
#[derive(Serialize)]
pub struct EnvValue {
    pub env: &'static str,
    pub title: &'static str,
    pub note: &'static str,
    pub value: Option<String>,
    pub secret: bool,
}

/// Answer of `GET /api/v1/settings`.
#[derive(Serialize)]
pub struct SettingsAnswer {
    pub categories: &'static [reg::Category],
    pub settings: Vec<SettingView>,
    /// Only for callers who may change settings.
    pub server: Vec<EnvValue>,
    pub kek_available: bool,
}

/// Answer of `GET /api/v1/settings/export`.
#[derive(Serialize)]
pub struct Export {
    pub settings_format: u32,
    pub exported_at: DateTime<Utc>,
    pub values: Map<String, Value>,
    pub secrets_not_included: Vec<&'static str>,
}

/// A setting an import changes.
#[derive(Serialize)]
pub struct ImportChange {
    pub key: String,
    pub title: &'static str,
    pub old: Value,
    pub new: Value,
    pub reset: bool,
}

/// A setting an import leaves alone, and why.
#[derive(Serialize)]
pub struct ImportSkip {
    pub key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<&'static str>,
    pub reason: &'static str,
}

/// Answer of `POST /api/v1/settings/import`.
#[derive(Serialize)]
pub struct ImportAnswer {
    pub changes: Vec<ImportChange>,
    pub skipped: Vec<ImportSkip>,
    pub applied: bool,
    /// With two-admin approval on: the request a second Owner must approve.
    pub request: Option<Box<reg::ChangeRequest>>,
}

fn describe(v: &Values, d: &reg::Def) -> SettingView {
    let (value, source) = v.effective(d);
    let stored = v.stored(d.key);
    SettingView {
        def: d.describe(),
        value,
        source,
        version: v.version(d.key),
        updated_by: stored.map(|s| s.updated_by.clone()),
        updated_at: stored.map(|s| s.updated_at),
        can_edit: source != Source::Environment && rbac::grants(d.edit.permission()),
        set: d.is_secret().then(|| v.sealed(d.key).is_some()),
    }
}

/// `GET /api/v1/settings`: registry, effective values and, for callers who may change settings,
/// the configuration that stays in the environment.
pub async fn list(State(st): State<AppState>) -> ApiResult<Json<SettingsAnswer>> {
    let v = reg::load(&st.pool, st.tenant_id).await?;
    let settings: Vec<SettingView> = reg::REGISTRY.iter().map(|d| describe(&v, d)).collect();
    let server = if rbac::grants("setting.edit") {
        server_config(&st)
    } else {
        Vec::new()
    };
    Ok(Json(SettingsAnswer {
        categories: reg::CATEGORIES,
        settings,
        server,
        kek_available: st.signer.is_some(),
    }))
}

#[derive(Deserialize)]
pub struct Patch {
    /// key -> new value; `null` resets to the default.
    values: Map<String, Value>,
    /// key -> version the editor saw; a mismatch is refused (someone else changed it).
    #[serde(default)]
    versions: BTreeMap<String, i32>,
    /// Why (shown to the second Owner when the change needs approval).
    #[serde(default)]
    reason: Option<String>,
}

/// What a change did: applied at once, or waiting for a second Owner.
pub enum Outcome {
    Applied,
    Requested(Box<reg::ChangeRequest>),
}

/// Validate every change before writing anything.
fn plan(st: &AppState, values: &Map<String, Value>) -> ApiResult<Vec<(&'static reg::Def, Change)>> {
    if values.is_empty() || values.len() > reg::REGISTRY.len() {
        return Err(ApiError::BadRequest(
            "`values` must name 1 or more settings".into(),
        ));
    }
    let mut plan = Vec::new();
    for (key, raw) in values {
        let d = reg::find(key)
            .ok_or_else(|| ApiError::BadRequest(format!("unknown setting `{key}`")))?;
        if d.device.is_some() && st.signer.is_none() {
            return Err(ApiError::Unavailable(
                "device-side settings are delivered in a signed policy: the server needs MDM_KEK"
                    .into(),
            ));
        }
        if !rbac::grants(d.edit.permission()) {
            return Err(ApiError::Forbidden {
                code: "forbidden",
                message: "your role does not allow changing this setting",
            });
        }
        if d.env_value().is_some() {
            return Err(ApiError::Conflict(format!(
                "`{key}` is set by {} on the server; change it there",
                d.env.unwrap_or("an environment variable")
            )));
        }
        let change = if raw.is_null() {
            Change::Reset
        } else {
            let ok = d.validate(raw).map_err(ApiError::BadRequest)?;
            if d.is_secret() {
                let signer = st.signer.as_ref().ok_or_else(|| {
                    ApiError::Unavailable("secret settings need MDM_KEK on the server".into())
                })?;
                // Staging reads this one without the KEK: it gets its own copy, sealed to the
                // feed-credential key (`write`), so that key must be configured.
                if mdm_db::app_updates::STAGING_SECRET_SETTINGS.contains(&d.key)
                    && st.feed_seal_key.is_none()
                {
                    return Err(ApiError::Unavailable(format!(
                        "`{key}` is read by mdm-staging, which needs MDM_FEED_SEAL_KEY on this server to receive it"
                    )));
                }
                let plain = ok.as_str().unwrap_or_default();
                Change::Secret(
                    signer
                        .kek
                        .seal(&reg::secret_aad(st.tenant_id, key), plain.as_bytes()),
                )
            } else {
                Change::Value(ok)
            }
        };
        plan.push((d, change));
    }
    Ok(plan)
}

/// Whether the plan switches automatic agent releases on.
fn turns_on_auto_release(current: &Values, plan: &[(&'static reg::Def, Change)]) -> bool {
    !current.bool(reg::AUTO_RELEASE)
        && plan.iter().any(|(d, c)| {
            d.key == reg::AUTO_RELEASE && matches!(c, Change::Value(v) if v.as_bool() == Some(true))
        })
}

/// Write planned changes inside `tx`, each audited. `Err(key)` when `key` changed since the
/// version in `versions` (the caller rolls back).
async fn write(
    st: &AppState,
    tx: &mut sqlx::PgConnection,
    current: &Values,
    plan: Vec<(&'static reg::Def, Change)>,
    versions: &BTreeMap<String, i32>,
    actor: &str,
    extra: &Value,
) -> ApiResult<Result<(), &'static str>> {
    for (d, change) in plan {
        if let Some(seen) = versions.get(d.key) {
            if *seen != current.version(d.key) {
                return Ok(Err(d.key));
            }
        }
        let (old, old_source) = current.effective(d);
        let stored_before = current
            .stored(d.key)
            .is_some_and(|s| s.value.is_some() || s.secret_sealed.is_some());
        let (action, mut detail) = match &change {
            Change::Reset if !stored_before => continue, // already the default
            Change::Reset if d.is_secret() => {
                ("setting.reset", json!({"key": d.key, "secret": true}))
            }
            Change::Reset => (
                "setting.reset",
                json!({"key": d.key, "old": old, "new": d.default_value()}),
            ),
            Change::Secret(_) => ("setting.changed", json!({"key": d.key, "secret": true})),
            Change::Value(new) if old_source == Source::Database && *new == old => continue,
            Change::Value(new) => (
                "setting.changed",
                json!({"key": d.key, "old": old, "new": new}),
            ),
        };
        // Staging's own copy of secrets it reads (PLAN.md, "Internet access through a proxy"),
        // sealed to the feed-credential key in the same transaction; dropped on reset.
        if mdm_db::app_updates::STAGING_SECRET_SETTINGS.contains(&d.key) {
            let copy = match (&change, &st.feed_seal_key, &st.signer) {
                (Change::Secret(sealed), Some((kid, public)), Some(signer)) => {
                    let plain = signer
                        .kek
                        .open(&reg::secret_aad(st.tenant_id, d.key), sealed)
                        .map_err(|e| {
                            ApiError::Internal(anyhow::anyhow!("opening {}: {e}", d.key))
                        })?;
                    let plain =
                        String::from_utf8(plain).map_err(|e| ApiError::Internal(e.into()))?;
                    Some((kid.clone(), *public, plain))
                }
                _ => None,
            };
            mdm_db::app_updates::put_staging_secret(
                &mut *tx,
                st.tenant_id,
                d.key,
                copy.as_ref().map(|(k, p, v)| (k.as_str(), p, v.as_str())),
            )
            .await?;
        }
        // Apps that follow the approval rule get the new one with it.
        if d.key == "updates.approval" {
            let new = match &change {
                Change::Value(v) => v.clone(),
                _ => d.default_value(),
            };
            if let Some(new) = new.as_str() {
                let n = mdm_db::app_updates::follow_approval(&mut *tx, st.tenant_id, new).await?;
                detail["apps_changed"] = json!(n);
            }
        }
        let version = reg::store(&mut *tx, st.tenant_id, d.key, change, actor).await?;
        detail["version"] = json!(version);
        if let (Some(dm), Some(em)) = (detail.as_object_mut(), extra.as_object()) {
            dm.extend(em.clone());
        }
        audit::append(
            &mut *tx,
            st.tenant_id,
            actor,
            action,
            &format!("setting:{}", d.key),
            detail,
        )
        .await?;
    }
    Ok(Ok(()))
}

fn stale(key: &str) -> ApiError {
    ApiError::Conflict(format!(
        "`{key}` was changed by someone else meanwhile; reload and try again"
    ))
}

/// Change settings: at once, or, with `settings.two_admin` on and an Owner-only setting in the
/// batch, as a request a different Owner must approve (PLAN.md, Global server settings page).
pub async fn change(
    st: &AppState,
    values: &Map<String, Value>,
    versions: &BTreeMap<String, i32>,
    reason: Option<&str>,
) -> ApiResult<Outcome> {
    mdm_http::check_len("reason", reason, 500)?;
    let plan = plan(st, values)?;
    let actor = rbac::actor();
    let owners = role_approval::Owners::load(st).await?;
    let mut tx = st.pool.begin().await?;
    let current = reg::load_for_update(&mut tx, st.tenant_id).await?;
    crate::windows_update::check_change(st, &current, &plan)?;
    crate::agent_updates::check_auto_release(st, turns_on_auto_release(&current, &plan)).await?;
    // Two settings can call for a second Owner by themselves: `keys.two_admin` and
    // `roles.two_admin`. Turning either off needs one, even in a batch with the other.
    let keys = key_approval::switching(st, &current, &plan).await?;
    let roles = owners.switching(&current, &plan)?;
    let off = keys == key_approval::Switch::Off || roles == role_approval::Switch::Off;
    let off_alone =
        keys == key_approval::Switch::OffAlone || roles == role_approval::Switch::OffAlone;
    let needs_second = off
        // The only Owner can always turn it off, so nobody is locked out.
        || !(off_alone && plan.len() == 1)
            && current.bool("settings.two_admin")
            && plan.iter().any(|(d, _)| d.edit == reg::Edit::Owner);
    if needs_second {
        let mut changes = Map::new();
        let mut seen = Map::new();
        let mut summary = Vec::new();
        for (d, c) in &plan {
            let version = versions
                .get(d.key)
                .copied()
                .unwrap_or_else(|| current.version(d.key));
            if version != current.version(d.key) {
                return Err(stale(d.key));
            }
            changes.insert(d.key.into(), c.to_json());
            seen.insert(d.key.into(), json!(version));
            let (old, _) = current.effective(d);
            summary.push(match c {
                Change::Secret(_) => json!({"key": d.key, "title": d.title, "secret": true}),
                Change::Reset => json!({"key": d.key, "title": d.title, "old": if d.is_secret() { Value::Null } else { old }, "new": d.default_value(), "reset": true, "secret": d.is_secret()}),
                Change::Value(v) => json!({"key": d.key, "title": d.title, "old": old, "new": v}),
            });
        }
        let hours = current.int("settings.request_hours");
        let req = reg::create_request(
            &mut tx,
            st.tenant_id,
            &Value::Object(changes),
            &Value::Object(seen),
            &json!(summary),
            reason,
            &actor,
            chrono::Utc::now() + chrono::Duration::hours(hours),
        )
        .await?;
        audit::append(
            &mut tx,
            st.tenant_id,
            &actor,
            "setting.change_requested",
            &format!("setting_request:{}", req.id),
            json!({"keys": values.keys().collect::<Vec<_>>(), "reason": reason}),
        )
        .await?;
        tx.commit().await?;
        return Ok(Outcome::Requested(Box::new(req)));
    }
    let device = plan.iter().any(|(d, _)| d.device.is_some());
    let windows_update = plan.iter().any(|(d, _)| {
        crate::windows_update::is_key(d.key) || crate::codesign::delivered_key(d.key)
    });
    // Turned on: the policies it changes get a new version (crate::user_copies).
    let user_copies = plan.iter().any(|(d, v)| {
        d.key == crate::user_copies::KEY && matches!(v, Change::Value(Value::Bool(true)))
    });
    if let Err(key) = write(st, &mut tx, &current, plan, versions, &actor, &json!({})).await? {
        return Err(stale(key));
    }
    tx.commit().await?;
    st.settings.invalidate(st.tenant_id);
    if device {
        crate::agent_settings::sync_all(st, &actor).await?;
    } else if windows_update {
        crate::windows_update::changed(st, &actor).await;
    }
    if user_copies {
        match crate::user_copies::republish(st, &actor).await {
            Ok(list) => tracing::info!(
                policies = list.len(),
                "people's own copies: policies published"
            ),
            Err(e) => tracing::warn!(error = ?e, "people's own copies: policies not published"),
        }
    }
    Ok(Outcome::Applied)
}

/// `PATCH /api/v1/settings`: change several settings in one transaction, each audited. `202`
/// with `request` when the change waits for a second Owner.
pub async fn patch(State(st): State<AppState>, Json(b): Json<Patch>) -> ApiResult<Response> {
    match change(&st, &b.values, &b.versions, b.reason.as_deref()).await? {
        Outcome::Applied => {
            // MyDM connection follows these at once, not at the next 15-minute check
            // (docs/design/server-access-policy.md).
            if b.values.keys().any(|k| k.starts_with("server_access.")) {
                let st = st.clone();
                tokio::spawn(async move {
                    if let Err(e) = crate::server_access::sync(&st).await {
                        tracing::warn!(error = %format!("{e:#}"), "MyDM connection policy not updated");
                    }
                });
            }
            Ok(list(State(st)).await?.into_response())
        }
        Outcome::Requested(r) => {
            Ok((StatusCode::ACCEPTED, Json(json!({ "request": r }))).into_response())
        }
    }
}

#[derive(Deserialize)]
pub struct RequestsQuery {
    #[serde(default)]
    open: bool,
    limit: Option<i64>,
}

/// `GET /api/v1/settings/requests?open=`: settings changes waiting for (or decided by) a second Owner.
pub async fn requests(
    State(st): State<AppState>,
    Query(q): Query<RequestsQuery>,
) -> ApiResult<Json<Items<reg::ChangeRequest>>> {
    let items = reg::list_requests(&st.pool, st.tenant_id, q.open, page_limit(q.limit)).await?;
    Ok(Json(Items { items }))
}

/// `POST /api/v1/settings/requests/{id}/approve`: a different Owner applies the change as asked.
pub async fn approve(
    State(st): State<AppState>,
    Path(id): Path<uuid::Uuid>,
) -> ApiResult<Json<SettingsAnswer>> {
    crate::break_glass::refuse_as_second_admin(&st).await?;
    let actor = rbac::actor();
    let owners = role_approval::Owners::load(&st).await?;
    let mut tx = st.pool.begin().await?;
    let r = open_request(&mut tx, &st, id).await?;
    if r.requested_by == actor {
        return Err(ApiError::Forbidden {
            code: "second_admin_required",
            message: "a different Owner must approve this change",
        });
    }
    let current = reg::load_for_update(&mut tx, st.tenant_id).await?;
    let mut plan = Vec::new();
    let mut gone = None;
    for (key, c) in r.changes.as_object().into_iter().flatten() {
        match (reg::find(key), Change::from_json(c)) {
            (Some(d), Some(c)) if d.env_value().is_none() => plan.push((d, c)),
            _ => gone = Some(key.clone()),
        }
    }
    let versions: BTreeMap<String, i32> =
        serde_json::from_value(r.versions.clone()).unwrap_or_default();
    crate::windows_update::check_change(&st, &current, &plan)?;
    crate::agent_updates::check_auto_release(&st, turns_on_auto_release(&current, &plan)).await?;
    key_approval::switching(&st, &current, &plan).await?;
    owners.switching(&current, &plan)?;
    let windows_update = plan.iter().any(|(d, _)| {
        crate::windows_update::is_key(d.key) || crate::codesign::delivered_key(d.key)
    });
    let extra = json!({"request_id": id, "requested_by": r.requested_by});
    let result = match gone {
        Some(k) => Err(k),
        None => write(&st, &mut tx, &current, plan, &versions, &actor, &extra)
            .await?
            .map_err(str::to_string),
    };
    if let Err(key) = result {
        // Something changed meanwhile: the request can't be applied as the requester saw it.
        drop(tx);
        let mut tx = st.pool.begin().await?;
        reg::decide_request(&mut tx, id, "stale", &actor).await?;
        audit::append(
            &mut tx,
            st.tenant_id,
            &actor,
            "setting.change_stale",
            &format!("setting_request:{id}"),
            json!({"key": key}),
        )
        .await?;
        tx.commit().await?;
        return Err(ApiError::Conflict(format!(
            "`{key}` changed since the request was made; the request is closed, ask again"
        )));
    }
    let device = r.changes.as_object().is_some_and(|m| {
        m.keys()
            .any(|k| reg::find(k).is_some_and(|d| d.device.is_some()))
    });
    reg::decide_request(&mut tx, id, "applied", &actor).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "setting.change_approved",
        &format!("setting_request:{id}"),
        json!({"requested_by": r.requested_by}),
    )
    .await?;
    tx.commit().await?;
    st.settings.invalidate(st.tenant_id);
    if device {
        crate::agent_settings::sync_all(&st, &actor).await?;
    } else if windows_update {
        crate::windows_update::changed(&st, &actor).await;
    }
    list(State(st)).await
}

/// `POST /api/v1/settings/requests/{id}/deny`: another Owner refuses it, or the requester withdraws it.
pub async fn deny(State(st): State<AppState>, Path(id): Path<uuid::Uuid>) -> ApiResult<StatusCode> {
    let actor = rbac::actor();
    let mut tx = st.pool.begin().await?;
    let r = open_request(&mut tx, &st, id).await?;
    let status = if r.requested_by == actor {
        "withdrawn"
    } else {
        "denied"
    };
    reg::decide_request(&mut tx, id, status, &actor).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        &format!("setting.change_{status}"),
        &format!("setting_request:{id}"),
        json!({"requested_by": r.requested_by}),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn open_request(
    tx: &mut sqlx::PgConnection,
    st: &AppState,
    id: uuid::Uuid,
) -> ApiResult<reg::ChangeRequest> {
    let r = reg::request_for_update(tx, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if r.status != "pending" {
        return Err(ApiError::Conflict(format!("the request is {}", r.status)));
    }
    Ok(r)
}

/// Export format version (`settings_format`); a newer major is refused on import.
pub const SETTINGS_FORMAT: u32 = 1;

/// `GET /api/v1/settings/export`: the settings changed from their defaults, as a file another
/// installation (or this one, later) can import. Secrets are never exported, only named.
pub async fn export(State(st): State<AppState>) -> ApiResult<Json<Export>> {
    let v = reg::load(&st.pool, st.tenant_id).await?;
    let mut values = Map::new();
    let mut secrets = Vec::new();
    for d in reg::REGISTRY {
        if d.is_secret() {
            if v.sealed(d.key).is_some() {
                secrets.push(d.key);
            }
            continue;
        }
        if let (value, Source::Database) = v.effective(d) {
            values.insert(d.key.to_string(), value);
        }
    }
    let mut tx = st.pool.begin().await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &rbac::actor(),
        "settings.exported",
        "settings",
        json!({"count": values.len()}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(Export {
        settings_format: SETTINGS_FORMAT,
        exported_at: chrono::Utc::now(),
        values,
        secrets_not_included: secrets,
    }))
}

#[derive(Deserialize)]
pub struct Import {
    settings_format: u32,
    /// key -> value; `null` resets to the default.
    values: Map<String, Value>,
    /// Only compare; change nothing.
    #[serde(default)]
    dry_run: bool,
}

/// `POST /api/v1/settings/import`: compare an export with the current settings and, unless
/// `dry_run`, apply the differences through the same checks, transaction and audit as `PATCH`.
/// Keys this release doesn't know, secrets, values locked by the environment and settings the
/// caller's role may not change are skipped and listed; an invalid value refuses the whole file.
pub async fn import(
    State(st): State<AppState>,
    Json(b): Json<Import>,
) -> ApiResult<Json<ImportAnswer>> {
    if b.settings_format != SETTINGS_FORMAT {
        return Err(ApiError::BadRequest(format!(
            "this server reads settings_format {SETTINGS_FORMAT}, the file is {}",
            b.settings_format
        )));
    }
    if b.values.len() > 1000 {
        return Err(ApiError::BadRequest("too many settings in the file".into()));
    }
    let v = reg::load(&st.pool, st.tenant_id).await?;
    let mut changes = Vec::new();
    let mut skipped = Vec::new();
    let mut apply = Map::new();
    for (key, raw) in &b.values {
        let Some(d) = reg::find(key) else {
            skipped.push(ImportSkip {
                key: key.clone(),
                title: None,
                reason: "unknown to this server version",
            });
            continue;
        };
        let reason = if d.is_secret() {
            Some("secrets are not imported; set it on the Settings page")
        } else if d.env_value().is_some() {
            Some("set by an environment variable on this server")
        } else if !rbac::grants(d.edit.permission()) {
            Some("your role may not change it")
        } else if d.key == key_approval::TWO_ADMIN && raw == &json!(true) && !v.bool(d.key) {
            key_approval::cannot_turn_on(&st).await?
        } else if d.key == role_approval::TWO_ADMIN && raw == &json!(true) && !v.bool(d.key) {
            role_approval::Owners::load(&st).await?.cannot_turn_on()
        } else {
            None
        };
        if let Some(r) = reason {
            skipped.push(ImportSkip {
                key: key.clone(),
                title: Some(d.title),
                reason: r,
            });
            continue;
        }
        let (old, source) = v.effective(d);
        let new = if raw.is_null() {
            d.default_value()
        } else {
            d.validate(raw)
                .map_err(|e| ApiError::BadRequest(format!("`{key}`: {e}")))?
        };
        if new == old && (raw.is_null() == (source == Source::Default)) {
            continue;
        }
        changes.push(ImportChange {
            key: key.clone(),
            title: d.title,
            old,
            new,
            reset: raw.is_null(),
        });
        apply.insert(key.clone(), raw.clone());
    }
    let applied = !b.dry_run && !apply.is_empty();
    let mut request = None;
    if applied {
        let versions = apply.keys().map(|k| (k.clone(), v.version(k))).collect();
        if let Outcome::Requested(r) =
            change(&st, &apply, &versions, Some("settings import")).await?
        {
            request = Some(r);
        }
    }
    Ok(Json(ImportAnswer {
        changes,
        skipped,
        applied: applied && request.is_none(),
        request,
    }))
}

#[derive(Deserialize)]
pub struct HistoryQuery {
    key: Option<String>,
    limit: Option<i64>,
}

/// `GET /api/v1/settings/history?key=`: who changed what, newest first (secrets: only that they changed).
pub async fn history(
    State(st): State<AppState>,
    Query(q): Query<HistoryQuery>,
) -> ApiResult<Json<Items<reg::History>>> {
    if let Some(k) = &q.key {
        mdm_http::check_len("key", Some(k), 100)?;
    }
    let rows = reg::history(
        &st.pool,
        st.tenant_id,
        q.key.as_deref(),
        page_limit(q.limit),
    )
    .await?;
    Ok(Json(Items { items: rows }))
}

/// `GET /api/v1/auth/branding` (public): what the sign-in page shows before anyone signs in.
pub async fn branding(State(st): State<AppState>) -> ApiResult<Json<Map<String, Value>>> {
    let v = values(&st).await?;
    Ok(Json(v.public()))
}

/// Configuration that stays in the environment (PLAN.md: infrastructure, secrets and addresses),
/// shown read-only. Secrets are never shown: only whether they are set (and the KEK's key IDs).
fn server_config(st: &AppState) -> Vec<EnvValue> {
    const PLAIN: &[(&str, &str, &str)] = &[
        (
            "MDM_PUBLIC_URL",
            "Device address",
            "HTTPS address devices enroll with and pin; moving it needs a migration, not a restart",
        ),
        (
            "MDM_BOOTSTRAP_URL",
            "Install script address",
            "Where devices fetch /mdm/install.*",
        ),
        (
            "MDM_CA_SHA256",
            "Pinned root CA",
            "Root CA hash written into the one-liners",
        ),
        (
            "MDM_CONSOLE_URL",
            "Console address",
            "WebAuthn origin: changing it invalidates every registered security key",
        ),
        (
            "MDM_ROLE",
            "Server role",
            "server, edge, staging or witness",
        ),
        ("MDM_API_LISTEN", "Admin API listener", ""),
        ("MDM_DEVICE_LISTEN", "Device API listener", ""),
        ("MDM_DEVICE_TLS_LISTEN", "Device API TLS listener", ""),
        ("MDM_BROKER_LISTEN", "MQTT listener", ""),
        ("MDM_SUPERVISOR_LISTEN", "Health endpoint", ""),
        ("MDM_TLS_NAMES", "TLS certificate names", ""),
        ("MDM_TLS_CERT", "TLS certificate file", ""),
        (
            "MDM_DEVICE_PROXY_CERT_DIR",
            "Reverse proxy certificate folder",
            "Where the certificate a reverse proxy shows to devices is written",
        ),
        ("MDM_CONTENT_DIR", "Content store directory", ""),
        ("MDM_CONSOLE_DIR", "Console files", ""),
        ("MDM_APP_LOGOS_DIR", "Substitute app icons", ""),
        ("MDM_BIN_DIR", "Service binaries", ""),
        ("MDM_NETBOOT_URL", "Network boot address", ""),
        ("MDM_NETBOOT_DIR", "Network boot files", ""),
        ("MDM_BOOT_IMAGE_DIR", "Boot image folder", ""),
        ("MDM_NETBOOT_TFTP_LISTEN", "TFTP listener", ""),
        ("MDM_NETBOOT_PROXYDHCP_LISTEN", "ProxyDHCP listener", ""),
    ];
    let env = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
    let item = |env: &'static str, title, note, value, secret| EnvValue {
        env,
        title,
        note,
        value,
        secret,
    };
    let mut out: Vec<EnvValue> = PLAIN
        .iter()
        .map(|&(k, title, note)| item(k, title, note, env(k), false))
        .collect();
    let db = env("MDM_DATABASE_URL").map(|u| mask_url_password(&u));
    out.push(item(
        "MDM_DATABASE_URL",
        "Database",
        "Password hidden",
        db,
        false,
    ));
    let kids = st.signer.as_ref().map(|s| s.kek.kids().join(", "));
    out.push(item(
        "MDM_KEK",
        "Key-encryption keys",
        "Key IDs only, newest first; the keys are never shown",
        kids,
        true,
    ));
    let tokens = env("MDM_ADMIN_TOKENS")
        .or_else(|| env("MDM_ADMIN_TOKEN"))
        .map(|t| {
            format!(
                "{} set",
                t.split(',').filter(|s| !s.trim().is_empty()).count()
            )
        });
    out.push(item(
        "MDM_ADMIN_TOKENS",
        "Bootstrap admin tokens",
        "Never shown",
        tokens,
        true,
    ));
    for (k, title) in [
        ("MDM_TLS_KEY", "TLS private key file"),
        ("MDM_FEED_SEAL_KEY", "Feed credential key"),
    ] {
        out.push(item(
            k,
            title,
            "Never shown",
            env(k).map(|_| "set".to_string()),
            true,
        ));
    }
    out
}

/// `postgres://user:pw@host/db` -> `postgres://user:***@host/db`.
fn mask_url_password(u: &str) -> String {
    let Some((scheme, rest)) = u.split_once("://") else {
        return "***".into();
    };
    let (auth, host) = match rest.rsplit_once('@') {
        Some(x) => x,
        None => return u.split('?').next().unwrap_or(u).to_string(),
    };
    let user = auth.split(':').next().unwrap_or("");
    let host = host.split('?').next().unwrap_or(host);
    format!("{scheme}://{user}:***@{host}")
}

/// Settings the auth middleware needs on every request (idle timeout).
pub async fn idle_minutes(st: &AppState) -> ApiResult<i64> {
    Ok(values(st).await?.int("auth.idle_minutes"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn database_passwords_are_masked() {
        assert_eq!(
            mask_url_password("postgres://mdm:s3cret@db:5432/mdm?sslmode=require"),
            "postgres://mdm:***@db:5432/mdm"
        );
        assert_eq!(mask_url_password("postgres://db/mdm"), "postgres://db/mdm");
        assert_eq!(mask_url_password("garbage"), "***");
    }
}
