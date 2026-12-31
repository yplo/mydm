// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Core admin handlers: device groups, enrollment tokens and one-liners, and the device list and
//! detail (paging, filters, search, retired devices hidden on request).
use crate::AppState;
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use chrono::{Duration, Utc};
use mdm_core::{secrets, DeviceStatus, Platform};
use mdm_db::{audit, devices, end_users, groups, inventory, tokens};
use mdm_http::{check_len, page_limit, page_offset, ApiError, ApiResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use uuid::Uuid;

#[derive(Serialize)]
pub struct Page<T> {
    items: Vec<T>,
    next_cursor: Option<String>,
    /// Every row the filter matches, on lists that can be read by `offset`.
    #[serde(skip_serializing_if = "Option::is_none")]
    total: Option<i64>,
}

// ---- device groups ---------------------------------------------------------

#[derive(Deserialize)]
pub struct CreateGroup {
    name: String,
}

pub async fn list_groups(State(st): State<AppState>) -> ApiResult<Json<Vec<groups::DeviceGroup>>> {
    Ok(Json(groups::list(&st.pool, st.tenant_id).await?))
}

/// `DELETE /api/v1/device-groups/{id}`: delete (archive) a group no active device is in. Its
/// enrollment tokens and group approvals are revoked and its assignments, app rollout rules,
/// approval rules and setting overrides removed; history and retired devices keep pointing at it
/// (`mdm_db::groups::archive`).
pub async fn delete_group(
    State(st): State<AppState>,
    axum::extract::Path(id): axum::extract::Path<uuid::Uuid>,
) -> ApiResult<Json<groups::Archived>> {
    let actor = crate::rbac::actor();
    let mut tx = st.pool.begin().await?;
    if mdm_db::default_policies::is_default_group(&mut tx, st.tenant_id, id).await? {
        return Err(ApiError::Conflict(
            "this is a platform's default group, which devices enrolled without a group join; it can't be deleted".into(),
        ));
    }
    if mdm_db::root_policy::is_ungrouped_group(&mut tx, st.tenant_id, id).await? {
        return Err(ApiError::Conflict(
            "devices without a group get this group's policies (MyDM's roots); it can't be deleted"
                .into(),
        ));
    }
    let done = match groups::archive(&mut tx, st.tenant_id, id, &actor).await? {
        Ok(d) => d,
        Err(groups::ArchiveRefused::NotFound) => return Err(ApiError::NotFound),
        Err(groups::ArchiveRefused::HasDevices(n)) => {
            return Err(ApiError::Conflict(format!(
                "{n} device(s) that aren't retired are still in this group: move or unenroll them first"
            )))
        }
    };
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor,
        "device_group.delete",
        &format!("device_group:{id}"),
        serde_json::to_value(&done).map_err(|e| ApiError::Internal(e.into()))?,
    )
    .await?;
    tx.commit().await?;
    Ok(Json(done))
}

pub async fn create_group(
    State(st): State<AppState>,
    Json(body): Json<CreateGroup>,
) -> ApiResult<(StatusCode, Json<groups::DeviceGroup>)> {
    let name = body.name.trim();
    if name.is_empty() {
        return Err(ApiError::BadRequest("`name` is required".into()));
    }
    check_len("name", Some(name), 200)?;
    let mut tx = st.pool.begin().await?;
    let group = groups::create(&mut tx, st.tenant_id, name)
        .await?
        .ok_or_else(|| {
            ApiError::BadRequest(format!("a device group named `{name}` already exists"))
        })?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &crate::rbac::actor(),
        "device_group.create",
        &format!("device_group:{}", group.id),
        json!({ "name": name }),
    )
    .await?;
    tx.commit().await?;
    // Device-side values set on the Settings page apply to the new group too.
    if let Err(e) = crate::agent_settings::sync_group(&st, group.id, &crate::rbac::actor()).await {
        tracing::warn!(group = %group.id, "settings policy for the new group: {e}");
    }
    // So do policies on every device group (a failure is made good within a minute).
    if let Err(e) = crate::all_groups::sync_group(&st, group.id, &crate::rbac::actor()).await {
        tracing::warn!(group = %group.id, "policies on every group for the new group: {e}");
    }
    Ok((StatusCode::CREATED, Json(group)))
}

// ---- enrollment tokens -----------------------------------------------------

#[derive(Deserialize, Default)]
pub struct CreateToken {
    #[serde(default)]
    pub(crate) description: Option<String>,
    #[serde(default)]
    pub(crate) platform: Option<Platform>,
    #[serde(default)]
    pub(crate) device_group_id: Option<Uuid>,
    /// Default 1 (one-time token).
    #[serde(default)]
    pub(crate) max_uses: Option<i32>,
    /// Default 24 hours, at most 30 days.
    #[serde(default)]
    pub(crate) ttl_hours: Option<i64>,
    /// Android only: the management mode enrolling devices must report (contract §31); absent =
    /// any mode.
    #[serde(default)]
    pub(crate) management_mode: Option<String>,
    /// Enroll only after a sign-in at the identity provider (part 5 of
    /// docs/design/android-work-profile-follow-ups.md); default false.
    #[serde(default)]
    pub(crate) require_signin: bool,
}

#[derive(Serialize)]
pub struct CreatedToken {
    /// The secret, shown only in this response.
    token: String,
    enrollment_token: tokens::EnrollmentToken,
}

pub async fn list_tokens(
    State(st): State<AppState>,
) -> ApiResult<Json<Vec<tokens::EnrollmentToken>>> {
    Ok(Json(tokens::list(&st.pool, st.tenant_id).await?))
}

/// How a new enrollment token is written.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum TokenForm {
    /// 256 bits, for commands and files.
    Long,
    /// 128 bits, to keep QR codes small.
    Short,
    /// A code people can type (`mdm_core::pairing`), for one device and a short time.
    PairingCode,
}

/// [`issue_token_as`] in the long or the short form.
pub(crate) async fn issue_token(
    st: &AppState,
    body: &CreateToken,
    default_ttl_hours: Option<i64>,
    max_ttl_hours: i64,
    audit_detail: Value,
    short: bool,
) -> ApiResult<(String, tokens::EnrollmentToken)> {
    let form = if short {
        TokenForm::Short
    } else {
        TokenForm::Long
    };
    issue_token_as(
        st,
        body,
        default_ttl_hours,
        max_ttl_hours,
        audit_detail,
        form,
    )
    .await
}

/// Validate, create and audit a token. `max_ttl_hours` differs per caller. Returns it as people
/// see it (a pairing code with its hyphens).
pub(crate) async fn issue_token_as(
    st: &AppState,
    body: &CreateToken,
    default_ttl_hours: Option<i64>,
    max_ttl_hours: i64,
    audit_detail: Value,
    form: TokenForm,
) -> ApiResult<(String, tokens::EnrollmentToken)> {
    check_len("description", body.description.as_deref(), 500)?;
    // Defaults from the global settings (`enrollment.token_max_uses`, `enrollment.token_hours`).
    let defaults = crate::settings::values(st).await?;
    let max_uses = body
        .max_uses
        .unwrap_or(defaults.int("enrollment.token_max_uses") as i32);
    if !(1..=10_000).contains(&max_uses) {
        return Err(ApiError::BadRequest(
            "`max_uses` must be between 1 and 10000".into(),
        ));
    }
    let ttl_hours = body.ttl_hours.unwrap_or(
        default_ttl_hours
            .unwrap_or_else(|| defaults.int("enrollment.token_hours"))
            .min(max_ttl_hours),
    );
    if !(1..=max_ttl_hours).contains(&ttl_hours) {
        return Err(ApiError::BadRequest(format!(
            "`ttl_hours` must be between 1 and {max_ttl_hours}"
        )));
    }
    if body.platform == Some(Platform::Unknown) {
        return Err(ApiError::BadRequest(
            "`platform` must be windows, linux, android or freebsd".into(),
        ));
    }
    if let Some(mode) = body.management_mode.as_deref() {
        if !mdm_core::android_privacy::is_mode(mode) {
            return Err(ApiError::BadRequest(
                "`management_mode` must be fully_managed, byod_work_profile or cope_work_profile"
                    .into(),
            ));
        }
        if body.platform != Some(Platform::Android) {
            return Err(ApiError::BadRequest(
                "`management_mode` needs `platform: android`".into(),
            ));
        }
    }

    let mut tx = st.pool.begin().await?;
    if let Some(gid) = body.device_group_id {
        if !groups::exists(&mut tx, st.tenant_id, gid).await? {
            return Err(ApiError::BadRequest(
                "`device_group_id` does not exist".into(),
            ));
        }
    }
    let secret = match form {
        TokenForm::Long => secrets::generate_secret("mdmenr"),
        TokenForm::Short => secrets::generate_short_secret("mdmenr"),
        TokenForm::PairingCode => mdm_core::pairing::display_code(&mdm_core::pairing::new_code()),
    };
    let hash = secrets::hash_secret(&mdm_core::pairing::token_as_stored(&secret));
    let row = tokens::create(
        &mut tx,
        st.tenant_id,
        &tokens::NewToken {
            token_hash: &hash,
            description: body.description.as_deref(),
            platform: body.platform.map(Platform::as_str),
            device_group_id: body.device_group_id,
            max_uses,
            expires_at: Utc::now() + Duration::hours(ttl_hours),
            created_by: &crate::rbac::actor(),
            management_mode: body.management_mode.as_deref(),
            require_signin: body.require_signin,
        },
    )
    .await?;
    let mut detail = json!({ "platform": row.platform, "device_group_id": row.device_group_id, "max_uses": max_uses, "expires_at": row.expires_at, "require_signin": row.require_signin });
    if let (Some(d), Value::Object(extra)) = (detail.as_object_mut(), audit_detail) {
        d.extend(extra);
    }
    audit::append(
        &mut tx,
        st.tenant_id,
        &crate::rbac::actor(),
        "enrollment_token.create",
        &format!("enrollment_token:{}", row.id),
        detail,
    )
    .await?;
    tx.commit().await?;
    Ok((secret, row))
}

pub async fn create_token(
    State(st): State<AppState>,
    Json(body): Json<CreateToken>,
) -> ApiResult<(StatusCode, Json<CreatedToken>)> {
    let (token, enrollment_token) =
        issue_token(&st, &body, None, 24 * 30, json!({}), false).await?;
    Ok((
        StatusCode::CREATED,
        Json(CreatedToken {
            token,
            enrollment_token,
        }),
    ))
}

#[derive(Deserialize, Default, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum EnrollMethod {
    #[default]
    Token,
    Oidc,
    #[serde(other)]
    Unknown,
}

#[derive(Deserialize)]
pub struct CreateOneLiners {
    #[serde(default)]
    method: EnrollMethod,
    #[serde(flatten)]
    token: CreateToken,
}

#[derive(Serialize)]
pub struct OneLiners {
    /// The secret, shown only in this response (it is also inside the commands).
    token: String,
    enrollment_token: tokens::EnrollmentToken,
    commands: mdm_core::install::InstallCommands,
    /// Whether the Windows command will install the agent: what the server knows of the MSIs'
    /// signatures.
    windows_agent: crate::windows_agent::WindowsAgent,
}

/// `POST /api/v1/enrollment/one-liners`: create a token and return the
/// PowerShell and bash one-liners for it (PLAN.md, One-line enrollment).
/// Defaults to 1 hour and 1 use; up to 7 days and many uses for bulk rollouts.
pub async fn create_one_liners(
    State(st): State<AppState>,
    Json(body): Json<CreateOneLiners>,
) -> ApiResult<(StatusCode, Json<OneLiners>)> {
    match body.method {
        EnrollMethod::Token => {}
        EnrollMethod::Oidc => {
            return Err(ApiError::BadRequest(
                "OIDC enrollment is not available yet; use `method: token`".into(),
            ))
        }
        EnrollMethod::Unknown => {
            return Err(ApiError::BadRequest(
                "`method` must be token or oidc".into(),
            ))
        }
    }
    let cfg = st.install.as_ref().ok_or_else(|| {
        ApiError::BadRequest(
            "one-line enrollment needs MDM_PUBLIC_URL to be configured on the server".into(),
        )
    })?;
    if matches!(body.token.platform, Some(Platform::Android)) {
        return Err(ApiError::BadRequest(
            "Android enrolls by QR code, not a one-liner".into(),
        ));
    }
    let (token, enrollment_token) = issue_token(
        &st,
        &body.token,
        Some(1), // one-liners show the token in the command: an hour unless asked otherwise
        24 * 7,
        json!({ "via": "one-liners" }),
        false,
    )
    .await?;
    let commands = mdm_core::install::install_commands(
        &cfg.bootstrap_url,
        &cfg.server_url,
        &token,
        st.ca_pin().await?.as_deref(),
        &mdm_db::apps::install_scripts(&st.pool, st.tenant_id).await?,
    )
    .map_err(|e| ApiError::Internal(anyhow::anyhow!(e)))?;
    Ok((
        StatusCode::CREATED,
        Json(OneLiners {
            token,
            enrollment_token,
            commands,
            windows_agent: crate::windows_agent::check(&st).await?,
        }),
    ))
}

pub async fn revoke_token(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<tokens::EnrollmentToken>> {
    let mut tx = st.pool.begin().await?;
    let row = tokens::revoke(&mut tx, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &crate::rbac::actor(),
        "enrollment_token.revoke",
        &format!("enrollment_token:{id}"),
        json!({}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(row))
}

// ---- devices ---------------------------------------------------------------

#[derive(Deserialize)]
pub struct DeviceQuery {
    platform: Option<Platform>,
    status: Option<DeviceStatus>,
    device_group_id: Option<Uuid>,
    cursor: Option<Uuid>,
    limit: Option<i64>,
    /// Rows to skip, for numbered pages (the total is in `counts`).
    #[serde(default)]
    offset: Option<i64>,
    /// Leave out retired devices (default false, so older clients see what they always saw).
    #[serde(default)]
    hide_retired: bool,
    /// Search hostname, serial, asset tag and IMEI.
    #[serde(default)]
    q: Option<String>,
    /// Only devices assigned to this device user.
    #[serde(default)]
    primary_user_id: Option<Uuid>,
    /// Only devices assigned to nobody.
    #[serde(default)]
    unassigned: bool,
    /// Only devices whose downloads wait: held back while roaming or on a metered network, or
    /// paused by the user (contract §45.4).
    #[serde(default)]
    downloads_held: bool,
    /// Also return `counts` for the whole filter (every page), for summary tiles.
    #[serde(default)]
    counts: bool,
    /// Only live devices in this state of their last policy report, as the home page counts
    /// them: `compliant`, `non_compliant`, `pending`, or `not_reporting` (none sent).
    #[serde(default)]
    compliance: Option<String>,
    /// Only live devices last seen like this, as the home page counts them: `recent`,
    /// `not_seen` (longer ago than the setting `devices.not_seen_days`) or `never`.
    #[serde(default)]
    seen: Option<String>,
    /// `none`: only live Windows, Linux and FreeBSD devices without any compliance profile
    /// result, as the Compliance page counts them (added 17 Dec 2026).
    #[serde(default)]
    profile_results: Option<String>,
    /// Only devices counted by this number of Compliance > Services: `reporting`, `finding`,
    /// `failed`, `rolled_back` or `pending_reboot` (added 17 Dec 2026). Linux services with
    /// `platform=linux`, Windows services otherwise.
    #[serde(default)]
    services: Option<String>,
    /// Only devices counted by this number of Security tools: `reporting`, `stale`,
    /// `with_<category>` or `without_<category>` (added 17 Dec 2026).
    #[serde(default)]
    security: Option<String>,
    /// With `security=stale`: signatures older than this many days (1–365, default 7), as on
    /// the Security tools page.
    #[serde(default)]
    stale_days: Option<i64>,
    /// `waiting`: only live devices whose certificate ended too long ago and that ask to come
    /// back (added 20 Dec 2026).
    #[serde(default)]
    reconnect: Option<String>,
    /// `waiting`: only live devices whose replacement waits for a second admin's approval.
    #[serde(default)]
    replacement: Option<String>,
    /// Only live devices of one group and platform (both needed) whose merged policy is
    /// `in_sync`, `not_yet_applied` or `not_reported`, as the group's effective policy counts
    /// them (added 23 Dec 2026).
    #[serde(default)]
    policy: Option<String>,
    /// Only live devices with this installed app, by its key in the installed apps.
    #[serde(default)]
    app_key: Option<String>,
    /// Only live devices with an installed app that is linked to this tracked app.
    #[serde(default)]
    app_source: Option<Uuid>,
    /// Only live devices on which MyDM installed this app of the catalog.
    #[serde(default)]
    app_id: Option<Uuid>,
    /// Only live devices with this product, by its key in the security tools.
    #[serde(default)]
    security_product: Option<String>,
    /// With `app_key`, `app_source`, `app_id` or `security_product`: only this version of it;
    /// empty for devices that report no version.
    #[serde(default)]
    app_version: Option<String>,
    /// Only active devices whose MyDM agent has this version.
    #[serde(default)]
    agent_version: Option<String>,
    /// Only live Windows, Linux and FreeBSD devices whose clock was `off` by more than the
    /// setting `devices.clock_off_secs`, `right`, or `not_reported` (added 30 Dec 2026).
    #[serde(default)]
    clock: Option<String>,
}

/// One of `allowed`, or a 400 naming them.
pub(crate) fn one_of<'a>(
    name: &str,
    v: Option<&'a str>,
    allowed: &[&str],
) -> ApiResult<Option<&'a str>> {
    match v {
        Some(v) if !allowed.contains(&v) => Err(ApiError::BadRequest(format!(
            "{name} must be one of {}",
            allowed.join(", ")
        ))),
        v => Ok(v),
    }
}

/// A page of devices; `counts` only when asked for (`?counts=true`).
#[derive(Serialize)]
pub struct DevicePage {
    items: Vec<devices::Device>,
    next_cursor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    counts: Option<devices::DeviceCounts>,
    /// With `counts`: the setting `devices.not_seen_days` that `seen=not_seen` uses, so the
    /// filter can be put in words.
    #[serde(skip_serializing_if = "Option::is_none")]
    not_seen_days: Option<i64>,
    /// With `counts` and a filter by an installed app or a security product: its name.
    #[serde(skip_serializing_if = "Option::is_none")]
    app_name: Option<String>,
    /// With `clock`: the setting `devices.clock_off_secs` that `clock=off` uses.
    #[serde(skip_serializing_if = "Option::is_none")]
    clock_off_secs: Option<i64>,
}

pub async fn list_devices(
    State(st): State<AppState>,
    Query(q): Query<DeviceQuery>,
) -> ApiResult<Json<DevicePage>> {
    let limit = page_limit(q.limit);
    let compliance = one_of(
        "compliance",
        q.compliance.as_deref(),
        mdm_db::dashboard::STATES,
    )?;
    let seen = one_of("seen", q.seen.as_deref(), mdm_db::dashboard::SEEN)?;
    let no_profile_results =
        one_of("profile_results", q.profile_results.as_deref(), &["none"])?.is_some();
    let replacement_waiting =
        one_of("replacement", q.replacement.as_deref(), &["waiting"])?.is_some();
    let reconnect_waiting = one_of("reconnect", q.reconnect.as_deref(), &["waiting"])?.is_some();
    let services = one_of(
        "services",
        q.services.as_deref(),
        mdm_db::services::DEVICE_STATES,
    )?;
    let security_states = mdm_db::security_tools::device_states();
    let security = one_of(
        "security",
        q.security.as_deref(),
        &security_states
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
    )?;
    let stale_cutoff = security.map(|_| {
        chrono::Utc::now()
            - chrono::Duration::days(
                q.stale_days
                    .unwrap_or(mdm_core::security_tools::DEFAULT_STALE_DAYS)
                    .clamp(1, 365),
            )
    });
    let clock = one_of("clock", q.clock.as_deref(), mdm_db::dashboard::CLOCKS)?;
    let (setting, clock_off_secs) = if seen.is_some() || clock.is_some() || q.counts {
        let v = st.settings.get(&st.pool, st.tenant_id).await?;
        (
            Some(v.int("devices.not_seen_days")),
            clock.map(|_| v.int("devices.clock_off_secs")),
        )
    } else {
        (None, None)
    };
    let not_seen_days = setting.map_or(0, crate::dashboard::days_i32);
    // A caller limited to device groups sees only theirs (auth middleware checks a named group).
    let groups = crate::rbac::scope();
    let policy = one_of("policy", q.policy.as_deref(), devices::POLICY_HOLD)?;
    let (policy_sha256, own) = match (policy, q.device_group_id, q.platform) {
        (None, ..) => (None, BTreeMap::new()),
        (Some(_), Some(group), Some(platform)) => {
            crate::effective::expected_hashes(&st, group, platform).await?
        }
        _ => {
            return Err(ApiError::BadRequest(
                "policy needs device_group_id and platform".into(),
            ))
        }
    };
    let (own_ids, own_shas): (Vec<Uuid>, Vec<String>) = own.into_iter().unzip();
    let installed = devices::Installed {
        app_key: q.app_key.as_deref(),
        source_id: q.app_source,
        app_id: q.app_id,
        security_product: q.security_product.as_deref(),
        version: q.app_version.as_deref(),
    };
    for (name, v) in [
        ("app_key", installed.app_key),
        ("security_product", installed.security_product),
        ("app_version", installed.version),
        ("agent_version", q.agent_version.as_deref()),
    ] {
        check_len(name, v, 300)?;
    }
    if installed.version.is_some() && !installed.is_set() {
        return Err(ApiError::BadRequest(
            "app_version needs app_key, app_source, app_id or security_product".into(),
        ));
    }
    let filter = devices::DeviceFilter {
        platform: q.platform.map(Platform::as_str),
        status: q.status.map(DeviceStatus::as_str),
        device_group_id: q.device_group_id,
        after: q.cursor,
        limit,
        offset: page_offset(q.offset),
        hide_retired: q.hide_retired,
        q: q.q
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= 100),
        primary_user_id: q.primary_user_id,
        unassigned: q.unassigned,
        downloads_held: q.downloads_held,
        compliance,
        seen,
        not_seen_days,
        groups: groups.as_deref(),
        no_profile_results,
        services,
        security,
        stale_cutoff,
        reconnect_waiting,
        replacement_waiting,
        policy,
        policy_sha256: policy_sha256.as_deref(),
        policy_own: (&own_ids, &own_shas),
        installed,
        agent_version: q.agent_version.as_deref(),
        clock,
        clock_off_secs: clock_off_secs.unwrap_or(300),
    };
    let items = devices::list(&st.pool, st.tenant_id, &filter).await?;
    let counts = if q.counts {
        Some(devices::counts(&st.pool, st.tenant_id, &filter).await?)
    } else {
        None
    };
    let app_name = if q.counts && installed.is_set() {
        devices::installed_name(
            &st.pool,
            st.tenant_id,
            groups.as_deref(),
            filter.platform,
            &installed,
        )
        .await?
    } else {
        None
    };
    let next_cursor = (items.len() as i64 == limit)
        .then(|| items.last().map(|d| d.id.to_string()))
        .flatten();
    Ok(Json(DevicePage {
        app_name,
        clock_off_secs,
        items,
        next_cursor,
        not_seen_days: counts.is_some().then_some(setting).flatten(),
        counts,
    }))
}

pub(crate) async fn load_device(st: &AppState, id: Uuid) -> ApiResult<devices::Device> {
    devices::get(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)
}

/// One device.
#[derive(Serialize)]
pub struct DeviceView {
    #[serde(flatten)]
    device: devices::Device,
    /// Reports of this device that arrived while the server was busy and wait to be applied.
    waiting_reports: i64,
}

pub async fn get_device(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<DeviceView>> {
    Ok(Json(DeviceView {
        device: load_device(&st, id).await?,
        waiting_reports: mdm_db::ingest::waiting_of_device(&st.pool, st.tenant_id, id).await?,
    }))
}

#[derive(Serialize)]
pub struct InventoryView {
    device_id: Uuid,
    sections: BTreeMap<String, Value>,
    /// Set when the answer is the inventory as it was at that time (§44.3).
    #[serde(skip_serializing_if = "Option::is_none")]
    as_of: Option<chrono::DateTime<Utc>>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    reconstructed: bool,
}

#[derive(Deserialize)]
pub struct InventoryQuery {
    as_of: Option<chrono::DateTime<Utc>>,
}

/// `GET /api/v1/devices/{id}/inventory[?as_of=<RFC 3339>]`: the current copy, or with `as_of`
/// the inventory as the server held it then (docs/contracts/v1.md §44.3). Sections the device
/// hadn't reported by then are absent; nothing reported yet gives no sections.
pub async fn get_inventory(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Query(q): Query<InventoryQuery>,
) -> ApiResult<Json<InventoryView>> {
    load_device(&st, id).await?;
    if let Some(at) = q.as_of {
        let sections = inventory::as_of(&st.pool, id, at)
            .await?
            .into_iter()
            .map(|v| {
                (
                    v.section.clone(),
                    json!({"section": v.section, "data": v.data, "sha256": v.sha256,
                           "observed_at": v.observed_at, "updated_at": v.received_at}),
                )
            })
            .collect();
        return Ok(Json(InventoryView {
            device_id: id,
            sections,
            as_of: Some(at),
            reconstructed: true,
        }));
    }
    let sections = inventory::current(&st.pool, id)
        .await?
        .into_iter()
        // Has account names, and its own endpoint (crate::provenance).
        .filter(|s| s.section != mdm_core::provenance::SECTION)
        .map(|s| {
            let section = s.section.clone();
            (section, serde_json::to_value(s).expect("row serialises"))
        })
        .collect();
    Ok(Json(InventoryView {
        device_id: id,
        sections,
        as_of: None,
        reconstructed: false,
    }))
}

#[derive(Deserialize)]
pub struct HardwareQuery {
    #[serde(default)]
    removed: bool,
}

/// `GET /api/v1/devices/{id}/hardware[?removed=true]`: the device's hardware components
/// (§44.1); with `removed`, also the ones that left.
pub async fn list_hardware(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Query(q): Query<HardwareQuery>,
) -> ApiResult<Json<Vec<inventory::HardwareComponent>>> {
    load_device(&st, id).await?;
    Ok(Json(inventory::hardware(&st.pool, id, q.removed).await?))
}

#[derive(Deserialize)]
pub struct TimelineQuery {
    before: Option<chrono::DateTime<Utc>>,
    limit: Option<i64>,
    /// Rows to skip, for numbered pages; a page then holds exactly `limit` rows.
    #[serde(default)]
    offset: Option<i64>,
    /// Comma-separated: apps, hardware, security, inventory, management. Default all.
    kinds: Option<String>,
}

/// `GET /api/v1/devices/{id}/timeline`: inventory changes, hardware and management events for
/// one device, newest first (§44.4). `next_cursor` is the `before` of the next page; with
/// `offset` the answer also carries the `total`.
pub async fn timeline(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Query(q): Query<TimelineQuery>,
) -> ApiResult<Json<Page<inventory::TimelineRow>>> {
    load_device(&st, id).await?;
    let kinds: Vec<String> = match q.kinds.as_deref().map(str::trim).filter(|k| !k.is_empty()) {
        None => inventory::TIMELINE_KINDS
            .iter()
            .map(|k| k.to_string())
            .collect(),
        Some(list) => {
            let mut out = Vec::new();
            for k in list.split(',').map(str::trim) {
                if !inventory::TIMELINE_KINDS.contains(&k) {
                    return Err(ApiError::BadRequest(format!(
                        "unknown kind `{}`; use {}",
                        k.chars().take(32).collect::<String>(),
                        inventory::TIMELINE_KINDS.join(", ")
                    )));
                }
                out.push(k.to_string());
            }
            out
        }
    };
    let limit = page_limit(q.limit);
    if let Some(offset) = q.offset {
        let offset = page_offset(Some(offset));
        let (items, total) =
            inventory::timeline_page(&st.pool, st.tenant_id, id, q.before, offset, limit, &kinds)
                .await?;
        return Ok(Json(Page {
            items,
            next_cursor: None,
            total: Some(total),
        }));
    }
    let items = inventory::timeline(&st.pool, st.tenant_id, id, q.before, limit, &kinds).await?;
    let next_cursor = (items.len() as i64 >= limit)
        .then(|| {
            items
                .last()
                .map(|r| r.at.to_rfc3339_opts(chrono::SecondsFormat::Micros, true))
        })
        .flatten();
    Ok(Json(Page {
        items,
        next_cursor,
        total: None,
    }))
}

#[derive(Deserialize)]
pub struct FleetChangesQuery {
    section: Option<String>,
    item: Option<String>,
    from: Option<chrono::DateTime<Utc>>,
    to: Option<chrono::DateTime<Utc>>,
    group_id: Option<Uuid>,
    cursor: Option<i64>,
    limit: Option<i64>,
}

/// `GET /api/v1/inventory/changes?section=&item=&from=&to=&group_id=`: which devices changed
/// something between two dates (§44.4), newest first. Scoped callers see their groups only.
pub async fn fleet_changes(
    State(st): State<AppState>,
    Query(q): Query<FleetChangesQuery>,
) -> ApiResult<Json<Page<Value>>> {
    let section = q
        .section
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| ApiError::BadRequest("`section` is required".into()))?;
    check_len("section", Some(&section), 64)?;
    check_len("item", q.item.as_deref(), 300)?;
    let groups: Option<Vec<Uuid>> = crate::rbac::scope().map(|s| s.into_iter().collect());
    let limit = page_limit(q.limit);
    let items = inventory::fleet_changes(
        &st.pool,
        st.tenant_id,
        groups.as_deref(),
        &section,
        q.item.as_deref(),
        q.from,
        q.to,
        q.group_id,
        q.cursor,
        limit,
    )
    .await?;
    let next_cursor = (items.len() as i64 == limit)
        .then(|| {
            items
                .last()
                .and_then(|c| c["id"].as_i64())
                .map(|i| i.to_string())
        })
        .flatten();
    Ok(Json(Page {
        items,
        next_cursor,
        total: None,
    }))
}

pub async fn list_apps(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Vec<inventory::DeviceApp>>> {
    load_device(&st, id).await?;
    Ok(Json(
        inventory::apps(&st.pool, id, crate::app_icons::on(&st).await?).await?,
    ))
}

#[derive(Deserialize)]
pub struct ChangesQuery {
    section: Option<String>,
    cursor: Option<i64>,
    limit: Option<i64>,
}

pub async fn list_changes(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Query(q): Query<ChangesQuery>,
) -> ApiResult<Json<Page<inventory::InventoryChange>>> {
    load_device(&st, id).await?;
    let limit = page_limit(q.limit);
    let items = inventory::changes(&st.pool, id, q.section.as_deref(), q.cursor, limit).await?;
    let next_cursor = (items.len() as i64 == limit)
        .then(|| items.last().map(|c| c.id.to_string()))
        .flatten();
    Ok(Json(Page {
        items,
        next_cursor,
        total: None,
    }))
}

#[derive(Deserialize)]
pub struct DevicePatch {
    /// Asset number or tag; an empty string clears it (the device's own tag then shows again).
    #[serde(default)]
    asset_tag: Option<String>,
    /// Device user to assign the device to; `null` unassigns it, leaving it out changes nothing.
    #[serde(default, deserialize_with = "some_or_null")]
    primary_user_id: Option<Option<Uuid>>,
}

/// A field that may be left out (`None`), `null` (`Some(None)`) or a value.
fn some_or_null<'de, D, T>(d: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(d).map(Some)
}

/// `PATCH /api/v1/devices/{id}`: admin-set details (asset tag, device user).
pub async fn patch_device(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<DevicePatch>,
) -> ApiResult<Json<devices::Device>> {
    if b.asset_tag.is_none() && b.primary_user_id.is_none() {
        return Err(ApiError::BadRequest("nothing to change".into()));
    }
    if b.primary_user_id.is_some() && !crate::rbac::grants("user.manage") {
        return Err(ApiError::Forbidden {
            code: "forbidden",
            message: "your role does not allow assigning devices to users",
        });
    }
    let before = load_device(&st, id).await?;
    // Another person's user groups bring other policies (docs/design/user-groups.md).
    let (mut gained, mut lost) = (vec![], vec![]);
    if b.primary_user_id
        .is_some_and(|u| u != before.primary_user_id)
    {
        if let Some(Some(u)) = b.primary_user_id {
            gained = crate::user_groups::check_new_owner(&st, u).await?;
        }
        if let Some(u) = before.primary_user_id {
            lost = mdm_db::user_groups::of_user(&st.pool, st.tenant_id, u).await?;
        }
        let kept: Vec<_> = gained
            .iter()
            .filter(|g| lost.contains(g))
            .cloned()
            .collect();
        gained.retain(|g| !kept.contains(g));
        lost.retain(|g| !kept.contains(g));
    }
    let mut tx = st.pool.begin().await?;
    let mut d = None;
    if let Some(tag) = &b.asset_tag {
        check_len("asset_tag", Some(tag), 64)?;
        d = devices::set_asset_tag(&mut tx, st.tenant_id, id, tag).await?;
        audit::append(
            &mut tx,
            st.tenant_id,
            &crate::rbac::actor(),
            "device.update",
            &format!("device:{id}"),
            json!({"asset_tag": tag}),
        )
        .await?;
    }
    if let Some(user) = b.primary_user_id {
        if let Some(u) = user {
            if !end_users::exists(&mut tx, st.tenant_id, u).await? {
                return Err(ApiError::BadRequest("no such device user".into()));
            }
        }
        d = devices::set_primary_user(&mut tx, st.tenant_id, id, user).await?;
        if before.primary_user_id != user {
            let names = |g: &[mdm_db::user_groups::GroupRef]| -> Vec<String> {
                g.iter().map(|g| g.name.clone()).collect()
            };
            audit::append(
                &mut tx,
                st.tenant_id,
                &crate::rbac::actor(),
                if user.is_some() {
                    "device.assign_user"
                } else {
                    "device.unassign_user"
                },
                &format!("device:{id}"),
                json!({"primary_user_id": user, "previous": before.primary_user_id,
                       "user_groups_gained": names(&gained), "user_groups_lost": names(&lost)}),
            )
            .await?;
            mdm_db::user_groups::nudge(&mut tx, st.tenant_id, &[id]).await?;
        }
    }
    let d = d.ok_or(ApiError::NotFound)?;
    tx.commit().await?;
    Ok(Json(d))
}
