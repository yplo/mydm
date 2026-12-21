// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Device users signing in on enrolled devices: `POST /device/v1/user-signin` and
//! `POST /device/v1/user-password` (PLAN.md, "User sign-in on enrolled devices and kiosk
//! hardening"; docs/contracts/v1.md §22, proposed; types in `mdm_core::user_signin`).
//!
//! The agent sends the MyDM username and password a person typed on the device. The server checks
//! them, makes the person the device's primary user (when allowed) and names the local account the
//! agent creates with that same password. The server never sends a password to a device. Answers
//! are `200` with a `result`, so an agent can tell a wrong password from an older server (`404`).
//!
//! Rules:
//! - Only for devices whose merged policy has user sign-in on.
//! - A device that has a live certificate must call with it (the bearer credential alone is not
//!   enough); devices enrolled before the CA existed use the interim bearer path until mTLS is
//!   mandatory (phase 2).
//! - Wrong passwords lock the user after `user_signin.lockout_failures` (on any device) and a device
//!   with `user_signin.device_failures_per_hour` failures must wait, so it can't try many names.
//! - An unknown user, a user without a password and a wrong password get the same answer and take
//!   the same time.
//! - Every attempt is kept in `user_signin_events` and audited; the password never is.

use crate::{certs, AppState, AuthedDevice};
use axum::{extract::State, http::request::Parts, Json};
use chrono::{Duration, Utc};
use mdm_core::policy::{merge, GroupManifest, PolicyVersion};
use mdm_core::user_signin::{
    account_name, valid_username, AccountType, LocalAccount, PasswordChangeRequest, Setting,
    SignedInUser, SigninRequest, SigninResponse, SigninResult, Who, MAX_PASSWORD, SETTING_ANDROID,
    SETTING_DESKTOP,
};
use mdm_core::Platform;
use mdm_db::{audit, devices, passwords, policies, user_signin as db};
use mdm_http::{ApiError, ApiResult};
use serde_json::{json, Value};
use uuid::Uuid;

/// Sign-in limits from the global settings.
pub(crate) struct Limits {
    min_password: usize,
    max_failures: i32,
    lock_minutes: i32,
    pub(crate) device_per_hour: i64,
}

pub(crate) async fn limits(st: &AppState, tenant_id: Uuid) -> ApiResult<Limits> {
    let v = st.settings.get(&st.pool, tenant_id).await?;
    Ok(Limits {
        min_password: v.int("user_signin.password_min_length") as usize,
        max_failures: v.int("user_signin.lockout_failures") as i32,
        lock_minutes: v.int("user_signin.lockout_minutes") as i32,
        device_per_hour: v.int("user_signin.device_failures_per_hour"),
    })
}

/// The TLS client certificate the request came with, if any (absent in the extractor below when
/// the request didn't come through the TLS listener).
pub struct PeerCert(pub Option<certs::PeerCertSha256>);

impl axum::extract::FromRequestParts<AppState> for PeerCert {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, _: &AppState) -> Result<Self, Self::Rejection> {
        Ok(PeerCert(
            parts.extensions.get::<certs::PeerCertSha256>().cloned(),
        ))
    }
}

/// A device with a live certificate must authenticate with it, not only with its bearer credential.
pub(crate) async fn require_cert_if_issued(
    st: &AppState,
    dev: &devices::DeviceIdentity,
    cert: &PeerCert,
) -> ApiResult<()> {
    if let Some(c) = &cert.0 {
        if certs::device_by_cert(st, &c.0)
            .await?
            .is_some_and(|d| d.id == dev.id)
        {
            return Ok(());
        }
    }
    let has_cert: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM issued_certs
                         WHERE device_id = $1 AND revoked_at IS NULL AND not_after > now())",
    )
    .bind(dev.id)
    .fetch_one(&st.pool)
    .await?;
    if has_cert {
        return Err(ApiError::Forbidden {
            code: "certificate_required",
            message: "user sign-in needs the device's client certificate",
        });
    }
    Ok(())
}

/// The device's merged user sign-in setting, or `None` when its policy doesn't have it on.
async fn setting(
    st: &AppState,
    tenant_id: Uuid,
    device: &devices::Device,
) -> ApiResult<Option<Setting>> {
    Ok(
        merged_setting(st, tenant_id, device, SETTING_DESKTOP, SETTING_ANDROID)
            .await?
            .and_then(|v| serde_json::from_value::<Setting>(v).ok())
            .filter(|s| s.enabled),
    )
}

/// The value of a setting type in the device's merged policy (`desktop` for Windows and Linux,
/// `android` for Android), as the device itself would merge it.
pub(crate) async fn merged_setting(
    st: &AppState,
    tenant_id: Uuid,
    device: &devices::Device,
    desktop: &str,
    android: &str,
) -> ApiResult<Option<Value>> {
    let wanted = match device.platform.parse().unwrap_or(Platform::Unknown) {
        Platform::Windows | Platform::Linux => desktop,
        Platform::Android => android,
        _ => return Ok(None),
    };
    Ok(merged_settings(st, tenant_id, device)
        .await?
        .into_iter()
        .find(|s| s.setting_type == wanted)
        .map(|s| s.value))
}

/// The device's merged policy, as the device itself would merge it.
pub(crate) async fn merged_settings(
    st: &AppState,
    tenant_id: Uuid,
    device: &devices::Device,
) -> ApiResult<Vec<mdm_core::policy::Setting>> {
    // A device without a group gets the group kept for those (MyDM's roots and what admins add).
    let Some(group) =
        mdm_db::root_policy::policy_group(&st.pool, tenant_id, device.device_group_id).await?
    else {
        return Ok(vec![]);
    };
    let platform: Platform = device.platform.parse().unwrap_or(Platform::Unknown);
    let Some(gm) = policies::latest_group_manifest(&st.pool, tenant_id, group).await? else {
        return Ok(vec![]);
    };
    let decode = |v: Value| -> anyhow::Result<Vec<u8>> {
        let env: mdm_core::envelope::Envelope = serde_json::from_value(v)?;
        Ok(env.payload_bytes()?)
    };
    let manifest: GroupManifest =
        serde_json::from_slice(&decode(gm.envelope).map_err(ApiError::Internal)?)
            .map_err(|e| ApiError::Internal(e.into()))?;
    let mut versions: Vec<PolicyVersion> = vec![];
    for env in policies::assigned_envelopes(&st.pool, tenant_id, group).await? {
        versions.push(
            serde_json::from_slice(&decode(env).map_err(ApiError::Internal)?)
                .map_err(|e| ApiError::Internal(e.into()))?,
        );
    }
    let merged = merge(&manifest.policies, &versions, platform);
    Ok(merged.settings.into_iter().map(|s| s.setting).collect())
}

fn result(r: SigninResult) -> Json<SigninResponse> {
    Json(SigninResponse::only(r))
}

fn not_allowed(message: &str) -> Json<SigninResponse> {
    let mut r = SigninResponse::only(SigninResult::NotAllowed);
    r.message = Some(message.into());
    Json(r)
}

fn check_input(username: &str, passwords_: &[&str]) -> ApiResult<()> {
    if !valid_username(username) {
        return Err(ApiError::BadRequest("`username` is not valid".into()));
    }
    if passwords_
        .iter()
        .any(|p| p.is_empty() || p.len() > MAX_PASSWORD)
    {
        return Err(ApiError::BadRequest(format!(
            "passwords must be 1-{MAX_PASSWORD} bytes"
        )));
    }
    Ok(())
}

fn password_problem(new: &str, old: &str, min: usize) -> Option<String> {
    if new.chars().count() < min {
        return Some(format!("The new password needs at least {min} characters."));
    }
    if new == old {
        return Some("The new password must be different from the old one.".into());
    }
    if new.chars().any(char::is_control) {
        return Some("The new password can't contain control characters.".into());
    }
    None
}

/// Outcome of checking a username and password (shared by sign-in and password change).
pub(crate) enum Checked {
    Answer(Json<SigninResponse>),
    Good(db::Credential),
}

/// Rate limits, lookup, lockout and password check, inside the caller's transaction. Failures are
/// recorded and audited here.
pub(crate) async fn check_credentials(
    tx: &mut sqlx::PgConnection,
    dev: &devices::DeviceIdentity,
    lim: &Limits,
    username: &str,
    password: &str,
) -> ApiResult<Checked> {
    let actor = format!("device:{}", dev.id);
    let hour_ago = Utc::now() - Duration::hours(1);
    if db::device_failures_since(tx, dev.id, hour_ago).await? >= lim.device_per_hour {
        db::insert_event(tx, dev.tenant_id, dev.id, None, username, "device_limited").await?;
        let mut r = SigninResponse::only(SigninResult::Locked);
        r.retry_after_secs = Some(3600);
        return Ok(Checked::Answer(Json(r)));
    }
    let found = db::find_for_signin(tx, dev.tenant_id, username).await?;
    let Some(cred) = found.filter(|c| c.password_hash.is_some()) else {
        passwords::dummy_verify(password);
        db::insert_event(tx, dev.tenant_id, dev.id, None, username, "bad_credentials").await?;
        audit::append(
            tx,
            dev.tenant_id,
            &actor,
            "device.user_signin_failed",
            &actor,
            json!({"username": username, "reason": "bad_credentials"}),
        )
        .await?;
        return Ok(Checked::Answer(result(SigninResult::BadCredentials)));
    };
    if let Some(until) = cred.locked_until.filter(|u| *u > Utc::now()) {
        passwords::dummy_verify(password);
        db::insert_event(tx, dev.tenant_id, dev.id, Some(cred.id), username, "locked").await?;
        let mut r = SigninResponse::only(SigninResult::Locked);
        r.retry_after_secs = Some((until - Utc::now()).num_seconds().max(1) as u64);
        return Ok(Checked::Answer(Json(r)));
    }
    let hash = cred.password_hash.clone().unwrap_or_default();
    if !passwords::verify(password, &hash) {
        let locked = db::record_failure(tx, cred.id, lim.max_failures, lim.lock_minutes).await?;
        db::insert_event(
            tx,
            dev.tenant_id,
            dev.id,
            Some(cred.id),
            username,
            "bad_credentials",
        )
        .await?;
        audit::append(
            tx,
            dev.tenant_id,
            &actor,
            "device.user_signin_failed",
            &actor,
            json!({"username": cred.username, "end_user_id": cred.id, "reason": "bad_credentials"}),
        )
        .await?;
        if let Some(until) = locked {
            audit::append(
                tx,
                dev.tenant_id,
                &actor,
                "end_user.locked",
                &format!("end_user:{}", cred.id),
                json!({"until": until, "device_id": dev.id}),
            )
            .await?;
        }
        return Ok(Checked::Answer(result(SigninResult::BadCredentials)));
    }
    if cred.disabled {
        db::insert_event(
            tx,
            dev.tenant_id,
            dev.id,
            Some(cred.id),
            username,
            "disabled",
        )
        .await?;
        return Ok(Checked::Answer(not_allowed(
            "This account is disabled. Ask your administrator.",
        )));
    }
    Ok(Checked::Good(cred))
}

/// `POST /device/v1/user-signin`.
pub async fn signin(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    cert: PeerCert,
    Json(req): Json<SigninRequest>,
) -> ApiResult<Json<SigninResponse>> {
    require_cert_if_issued(&st, &dev, &cert).await?;
    let mut pws = vec![req.password.as_str()];
    if let Some(n) = &req.new_password {
        pws.push(n);
    }
    check_input(&req.username, &pws)?;
    let device = devices::get(&st.pool, dev.tenant_id, dev.id)
        .await?
        .ok_or(ApiError::Unauthorized)?;
    let Some(setting) = setting(&st, dev.tenant_id, &device)
        .await?
        .filter(|s| s.mydm_password)
    else {
        return Ok(not_allowed(
            "Sign-in with a MyDM account is not turned on for this device.",
        ));
    };
    let lim = limits(&st, dev.tenant_id).await?;
    let actor = format!("device:{}", dev.id);

    let mut tx = st.pool.begin().await?;
    let cred = match check_credentials(&mut tx, &dev, &lim, &req.username, &req.password).await? {
        Checked::Answer(a) => {
            tx.commit().await?;
            return Ok(a);
        }
        Checked::Good(c) => c,
    };

    // Whose device it is.
    let primary = device.primary_user_id;
    let allowed = match setting.who {
        Who::AnyUser => true,
        Who::AssignedOnly => primary.is_none() || primary == Some(cred.id),
        Who::Unknown => primary == Some(cred.id),
    };
    if !allowed {
        db::insert_event(
            &mut tx,
            dev.tenant_id,
            dev.id,
            Some(cred.id),
            &cred.username,
            "not_allowed",
        )
        .await?;
        tx.commit().await?;
        return Ok(not_allowed("This device is assigned to someone else."));
    }

    // The local account.
    let Some(name) = account_name(&setting.name_prefix, &cred.username) else {
        db::insert_event(
            &mut tx,
            dev.tenant_id,
            dev.id,
            Some(cred.id),
            &cred.username,
            "bad_name",
        )
        .await?;
        tx.commit().await?;
        return Ok(not_allowed(
            "Your username can't be used as an account name on this device. Ask your administrator.",
        ));
    };
    if db::account_taken(&mut tx, dev.id, cred.id, &name).await? {
        db::insert_event(
            &mut tx,
            dev.tenant_id,
            dev.id,
            Some(cred.id),
            &cred.username,
            "name_taken",
        )
        .await?;
        tx.commit().await?;
        return Ok(not_allowed(
            "Another person already has an account of that name on this device.",
        ));
    }

    // One-time password: the person picks a new one in the same exchange.
    let mut changed = false;
    if let Some(new) = req.new_password.as_deref() {
        if let Some(problem) = password_problem(new, &req.password, lim.min_password) {
            tx.commit().await?;
            let mut r = SigninResponse::only(SigninResult::PasswordRejected);
            r.message = Some(problem);
            r.password_min_length = Some(lim.min_password as u32);
            return Ok(Json(r));
        }
        db::set_password(
            &mut tx,
            dev.tenant_id,
            cred.id,
            &passwords::hash(new),
            false,
        )
        .await?;
        changed = true;
    } else if cred.must_change {
        tx.commit().await?;
        let mut r = SigninResponse::only(SigninResult::MustChange);
        r.password_min_length = Some(lim.min_password as u32);
        return Ok(Json(r));
    }

    db::record_success(&mut tx, cred.id).await?;
    let account_type = match setting.account_type {
        AccountType::Administrator => AccountType::Administrator,
        _ => AccountType::Standard,
    };
    let type_str = match account_type {
        AccountType::Administrator => "administrator",
        _ => "standard",
    };
    db::upsert_account(&mut tx, dev.tenant_id, dev.id, cred.id, &name, type_str).await?;
    // The server checked the password: the next SSO session of this account says so (§41).
    crate::sso::proved(&mut tx, &dev, cred.id, &name, "pwd").await?;
    if primary.is_none() {
        devices::set_primary_user(&mut tx, dev.tenant_id, dev.id, Some(cred.id)).await?;
        audit::append(
            &mut tx,
            dev.tenant_id,
            &actor,
            "device.assign_user",
            &actor,
            json!({"primary_user_id": cred.id, "reason": "user_signin"}),
        )
        .await?;
    }
    if changed {
        audit::append(
            &mut tx,
            dev.tenant_id,
            &actor,
            "end_user.password_changed",
            &format!("end_user:{}", cred.id),
            json!({"device_id": dev.id, "one_time": cred.must_change}),
        )
        .await?;
    }
    db::insert_event(
        &mut tx,
        dev.tenant_id,
        dev.id,
        Some(cred.id),
        &cred.username,
        "ok",
    )
    .await?;
    audit::append(
        &mut tx,
        dev.tenant_id,
        &actor,
        "device.user_signin",
        &actor,
        json!({"end_user_id": cred.id, "username": cred.username, "account": name,
               "account_type": type_str}),
    )
    .await?;
    tx.commit().await?;

    Ok(Json(SigninResponse {
        result: SigninResult::Ok,
        user: Some(SignedInUser {
            id: cred.id,
            username: cred.username,
            display_name: cred.display_name,
        }),
        account: Some(LocalAccount { name, account_type }),
        retry_after_secs: None,
        message: None,
        password_min_length: None,
    }))
}

/// `POST /device/v1/user-signin/ticket` (contract §23.8, added 6 Dec 2026): sign-in with the work
/// account. The person signed in at the identity provider through the sign-in broker on the
/// device's own `bind_user` request; the agent hands in the one-time ticket instead of a password.
/// The same rules as a password sign-in decide (`who`, the account name, disabled people), and
/// the answer names the local account. The password the account gets is picked on the device and
/// never reaches the server. A ticket is used up even when the answer is `not_allowed`.
pub async fn signin_with_ticket(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    cert: PeerCert,
    Json(req): Json<mdm_core::api::SigninTicketUse>,
) -> ApiResult<Json<SigninResponse>> {
    require_cert_if_issued(&st, &dev, &cert).await?;
    let device = devices::get(&st.pool, dev.tenant_id, dev.id)
        .await?
        .ok_or(ApiError::Unauthorized)?;
    let Some(setting) = setting(&st, dev.tenant_id, &device)
        .await?
        .filter(|s| s.work_account)
    else {
        return Ok(not_allowed(
            "Sign-in with a work account is not turned on for this device.",
        ));
    };
    let lim = limits(&st, dev.tenant_id).await?;
    let actor = format!("device:{}", dev.id);

    let mut tx = st.pool.begin().await?;
    let r = crate::signin::take_ticket(&mut tx, &req.ticket).await?;
    if r.purpose != "bind_user" || r.device_id != Some(dev.id) || r.tenant_id != dev.tenant_id {
        // Rolled back: the ticket stays usable on its own device until it expires.
        return Err(crate::signin::BAD_TICKET);
    }
    let person = crate::signin::user_of(&r);
    let (id, created) = mdm_db::end_users::upsert_from_idp(
        &mut tx,
        dev.tenant_id,
        &mdm_db::end_users::IdpPerson {
            subject: &person.subject,
            display_name: &person.display_name,
            upn: person.upn.as_deref(),
            email: person.email.as_deref(),
            groups: &person.groups,
        },
        &actor,
    )
    .await?;
    if created {
        audit::append(
            &mut tx,
            dev.tenant_id,
            &actor,
            "end_user.create",
            &format!("end_user:{id}"),
            json!({"source": "idp", "subject": person.subject, "upn": person.upn,
                   "signin_request_id": r.id}),
        )
        .await?;
    }
    audit::append(
        &mut tx,
        dev.tenant_id,
        &actor,
        "signin_request.used",
        &format!("signin_request:{}", r.id),
        json!({"purpose": r.purpose, "device_id": dev.id, "end_user_id": id,
               "for": "user_signin"}),
    )
    .await?;
    let cred = db::find_by_id(&mut tx, dev.tenant_id, id)
        .await?
        .ok_or_else(|| ApiError::Internal(anyhow::anyhow!("the device user just made is gone")))?;
    let answer = decide(&mut tx, &dev, &device, &setting, &cred, &actor).await?;
    tx.commit().await?;
    Ok(Json(match answer {
        Ok(account) => {
            let mut a = SigninResponse::only(SigninResult::Ok);
            a.user = Some(SignedInUser {
                id: cred.id,
                username: cred.username,
                display_name: cred.display_name,
            });
            a.account = Some(account);
            a.password_min_length = Some(lim.min_password as u32);
            a
        }
        Err(message) => {
            let mut a = SigninResponse::only(SigninResult::NotAllowed);
            a.message = Some(message.into());
            a
        }
    }))
}

/// The work-account sign-in's decision for an accepted person: allowed on this device, the
/// account name, then recorded as a password sign-in records it. `Err` is the message for
/// `not_allowed`.
async fn decide(
    tx: &mut sqlx::PgConnection,
    dev: &devices::DeviceIdentity,
    device: &devices::Device,
    setting: &Setting,
    cred: &db::Credential,
    actor: &str,
) -> ApiResult<Result<LocalAccount, &'static str>> {
    if cred.disabled {
        db::insert_event(
            tx,
            dev.tenant_id,
            dev.id,
            Some(cred.id),
            &cred.username,
            "disabled",
        )
        .await?;
        return Ok(Err("This account is disabled. Ask your administrator."));
    }
    let primary = device.primary_user_id;
    let allowed = match setting.who {
        Who::AnyUser => true,
        Who::AssignedOnly => primary.is_none() || primary == Some(cred.id),
        Who::Unknown => primary == Some(cred.id),
    };
    if !allowed {
        db::insert_event(
            tx,
            dev.tenant_id,
            dev.id,
            Some(cred.id),
            &cred.username,
            "not_allowed",
        )
        .await?;
        return Ok(Err("This device is assigned to someone else."));
    }
    let Some(name) = account_name(&setting.name_prefix, &cred.username) else {
        db::insert_event(
            tx,
            dev.tenant_id,
            dev.id,
            Some(cred.id),
            &cred.username,
            "bad_name",
        )
        .await?;
        return Ok(Err(
            "Your username can't be used as an account name on this device. Ask your administrator.",
        ));
    };
    if db::account_taken(tx, dev.id, cred.id, &name).await? {
        db::insert_event(
            tx,
            dev.tenant_id,
            dev.id,
            Some(cred.id),
            &cred.username,
            "name_taken",
        )
        .await?;
        return Ok(Err(
            "Another person already has an account of that name on this device.",
        ));
    }
    let (account_type, type_str) = match setting.account_type {
        AccountType::Administrator => (AccountType::Administrator, "administrator"),
        _ => (AccountType::Standard, "standard"),
    };
    db::upsert_account(tx, dev.tenant_id, dev.id, cred.id, &name, type_str).await?;
    crate::sso::proved(tx, dev, cred.id, &name, "fed").await?;
    if primary.is_none() {
        devices::set_primary_user(tx, dev.tenant_id, dev.id, Some(cred.id)).await?;
        audit::append(
            tx,
            dev.tenant_id,
            actor,
            "device.assign_user",
            actor,
            json!({"primary_user_id": cred.id, "reason": "user_signin"}),
        )
        .await?;
    }
    db::insert_event(
        tx,
        dev.tenant_id,
        dev.id,
        Some(cred.id),
        &cred.username,
        "ok",
    )
    .await?;
    audit::append(
        tx,
        dev.tenant_id,
        actor,
        "device.user_signin",
        actor,
        json!({"end_user_id": cred.id, "username": cred.username, "account": name,
               "account_type": type_str, "method": "work_account"}),
    )
    .await?;
    Ok(Ok(LocalAccount { name, account_type }))
}

/// `POST /device/v1/user-password`: a person changed their password on the device; the MyDM
/// password follows. Same checks and limits as a sign-in, and only for a person who has an account
/// on this device.
pub async fn change_password(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    cert: PeerCert,
    Json(req): Json<PasswordChangeRequest>,
) -> ApiResult<Json<SigninResponse>> {
    require_cert_if_issued(&st, &dev, &cert).await?;
    check_input(&req.username, &[&req.old_password, &req.new_password])?;
    let device = devices::get(&st.pool, dev.tenant_id, dev.id)
        .await?
        .ok_or(ApiError::Unauthorized)?;
    if setting(&st, dev.tenant_id, &device).await?.is_none() {
        return Ok(not_allowed(
            "Sign-in with a MyDM account is not turned on for this device.",
        ));
    }
    let lim = limits(&st, dev.tenant_id).await?;
    let mut tx = st.pool.begin().await?;
    let cred =
        match check_credentials(&mut tx, &dev, &lim, &req.username, &req.old_password).await? {
            Checked::Answer(a) => {
                tx.commit().await?;
                return Ok(a);
            }
            Checked::Good(c) => c,
        };
    let has_account = db::accounts_for_device(&st.pool, dev.tenant_id, dev.id)
        .await?
        .iter()
        .any(|a| a.end_user_id == cred.id);
    if !has_account {
        tx.commit().await?;
        return Ok(not_allowed("You have no account on this device."));
    }
    if let Some(problem) = password_problem(&req.new_password, &req.old_password, lim.min_password)
    {
        tx.commit().await?;
        let mut r = SigninResponse::only(SigninResult::PasswordRejected);
        r.message = Some(problem);
        r.password_min_length = Some(lim.min_password as u32);
        return Ok(Json(r));
    }
    db::set_password(
        &mut tx,
        dev.tenant_id,
        cred.id,
        &passwords::hash(&req.new_password),
        false,
    )
    .await?;
    db::record_success(&mut tx, cred.id).await?;
    db::insert_event(
        &mut tx,
        dev.tenant_id,
        dev.id,
        Some(cred.id),
        &cred.username,
        "password_changed",
    )
    .await?;
    audit::append(
        &mut tx,
        dev.tenant_id,
        &format!("device:{}", dev.id),
        "end_user.password_changed",
        &format!("end_user:{}", cred.id),
        json!({"device_id": dev.id, "one_time": false}),
    )
    .await?;
    tx.commit().await?;
    Ok(result(SigninResult::Ok))
}
