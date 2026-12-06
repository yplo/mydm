// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Device side of sign-in factors (contract §35; docs/design/identity-sso-and-sign-in-security.md,
//! "Registering and removing factors"). The agent names the local account from the connection of
//! the tray or sign-in screen that asked, never from what the person typed, and checks the
//! account's password (and, to remove one, another factor) before it calls these routes.
//!
//! - `POST /device/v1/factors`: start an authenticator app (TOTP) or token (HOTP) registration;
//!   the secret is made here, sealed under the KEK and shown once as a QR code by the tray. With
//!   a `serial`: from the hardware token an admin assigned to the device's user (contract §35.8);
//!   its seed never leaves the server here, the person types a code the token shows.
//! - `POST /device/v1/factors/{id}/confirm`: the person typed a code; the factor becomes active,
//!   and the holder's first factor comes with ten recovery codes (shown once).
//! - `DELETE /device/v1/factors/{id}`: the person removed one in the tray.
//! - `GET /device/v1/factors`: every factor and recovery code hash the device needs to check
//!   sign-ins offline. The device replaces what it held with the answer.
//! - `POST /device/v1/factors/usage`: HOTP counters, last use and spent recovery codes.

use crate::{AppState, AuthedDevice};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use base64::Engine as _;
use chrono::{Duration, Utc};
use mdm_core::signin_factor::{
    self as sf, DeviceFactor, DeviceFactors, FactorConfirm, FactorConfirmed, FactorRemove,
    FactorStart, FactorStarted, FactorUsage, Holder, Kind, RecoveryHash,
};
use mdm_db::{audit, devices, signin_factors as db};
use mdm_http::{check_len, ApiError, ApiResult};
use serde_json::json;
use std::collections::HashMap;
use uuid::Uuid;

const NOT_FOUND: ApiError = ApiError::NotFound;

fn aad(id: Uuid) -> String {
    format!("signin_factor:{id}")
}

fn kek(st: &AppState) -> ApiResult<&mdm_signer::Kek> {
    st.kek
        .as_ref()
        .ok_or_else(|| ApiError::Unavailable("sign-in factors need MDM_KEK on the server".into()))
}

fn check_account(account: &str) -> ApiResult<()> {
    if account.trim().is_empty() {
        return Err(ApiError::BadRequest("`account` is required".into()));
    }
    check_len("account", Some(account), 256)
}

async fn primary_user(st: &AppState, device_id: Uuid) -> ApiResult<Option<Uuid>> {
    Ok(
        sqlx::query_scalar("SELECT primary_user_id FROM devices WHERE id = $1")
            .bind(device_id)
            .fetch_one(&st.pool)
            .await?,
    )
}

/// The factor `id`, if its holder covers `account` on this device.
async fn own_factor(
    conn: &mut sqlx::PgConnection,
    dev: &devices::DeviceIdentity,
    id: Uuid,
    account: &str,
) -> ApiResult<db::Factor> {
    let f = db::get(&mut *conn, id).await?.ok_or(NOT_FOUND)?;
    let bound = db::bindings_of_holder(&mut *conn, f.holder_id)
        .await?
        .into_iter()
        .any(|b| b.device_id == dev.id && b.account.eq_ignore_ascii_case(account));
    if f.tenant_id != dev.tenant_id || !bound {
        return Err(NOT_FOUND);
    }
    Ok(f)
}

/// `POST /device/v1/factors`
pub async fn start(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    Json(b): Json<FactorStart>,
) -> ApiResult<(StatusCode, Json<FactorStarted>)> {
    check_account(&b.account)?;
    check_len("label", Some(&b.label), 100)?;
    if let Some(serial) = b.serial.as_deref() {
        return start_token(st, dev, &b, serial).await;
    }
    let kind = b.kind.unwrap_or(Kind::Totp);
    if kind == Kind::SecurityKey {
        return start_key(st, dev, &b).await;
    }
    if !kind.is_otp() {
        return Err(ApiError::BadRequest(
            "`kind` must be `totp`, `hotp` or `security_key`".into(),
        ));
    }
    let kek = kek(&st)?;
    // Registrations nobody confirmed are dropped a day after they expired.
    db::drop_stale(&st.pool).await?;
    let primary = primary_user(&st, dev.id).await?;
    let mut tx = st.pool.begin().await?;
    let holder = db::holder_for(&mut tx, dev.tenant_id, dev.id, b.account.trim(), primary).await?;
    let id = Uuid::now_v7();
    let secret = sf::new_otp_secret();
    let sealed = kek.seal(&aad(id), secret.as_bytes());
    let expires_at = Utc::now() + Duration::minutes(sf::PENDING_MINUTES);
    let label = if b.label.trim().is_empty() {
        match kind {
            Kind::Hotp => "Token",
            _ => "Authenticator app",
        }
    } else {
        b.label.trim()
    };
    db::insert_pending(
        &mut tx,
        &db::NewFactor {
            id,
            tenant_id: dev.tenant_id,
            holder_id: holder.id,
            kind: kind.as_str(),
            label,
            secret_sealed: Some(&sealed),
            credential_id: None,
            public_key: None,
            registered_device_id: dev.id,
            expires_at,
            hotp_counter: 0,
            token_id: None,
        },
    )
    .await?;
    tx.commit().await?;
    let otpauth_uri = sf::otpauth_uri(kind, b.account.trim(), &secret);
    Ok((
        StatusCode::CREATED,
        Json(FactorStarted {
            id,
            kind,
            secret,
            otpauth_uri,
            expires_at,
            serial: None,
        }),
    ))
}

/// A security key the device registered (contract §35.9): its credential ID and COSE public key,
/// checked for shape (ES256 or EdDSA). Nothing secret. The device vouches for the key, as a
/// browser does for the console's keys (attestation `none`), and confirms it with an empty code.
async fn start_key(
    st: AppState,
    dev: devices::DeviceIdentity,
    b: &FactorStart,
) -> ApiResult<(StatusCode, Json<FactorStarted>)> {
    let bad = |m: &str| ApiError::BadRequest(m.to_string());
    let (Some(cred), Some(pk)) = (b.credential_id.as_deref(), b.public_key.as_deref()) else {
        return Err(bad("a security key needs `credential_id` and `public_key`"));
    };
    check_len("credential_id", Some(cred), 1400)?;
    check_len("public_key", Some(pk), 400)?;
    let unb64 = |s: &str| {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(s.trim_end_matches('='))
            .ok()
    };
    let id_bytes = unb64(cred).filter(|b| !b.is_empty() && b.len() <= 1023);
    let key = unb64(pk).filter(|k| mdm_core::fido::cose_alg(k).is_ok());
    if id_bytes.is_none() || key.is_none() {
        return Err(bad(
            "`credential_id` or `public_key` is not a usable security key",
        ));
    }
    db::drop_stale(&st.pool).await?;
    let primary = primary_user(&st, dev.id).await?;
    let mut tx = st.pool.begin().await?;
    let holder = db::holder_for(&mut tx, dev.tenant_id, dev.id, b.account.trim(), primary).await?;
    let id = Uuid::now_v7();
    let expires_at = Utc::now() + Duration::minutes(sf::PENDING_MINUTES);
    let label = if b.label.trim().is_empty() {
        "Security key"
    } else {
        b.label.trim()
    };
    db::insert_pending(
        &mut tx,
        &db::NewFactor {
            id,
            tenant_id: dev.tenant_id,
            holder_id: holder.id,
            kind: Kind::SecurityKey.as_str(),
            label,
            secret_sealed: None,
            credential_id: Some(cred.trim_end_matches('=')),
            public_key: Some(pk.trim_end_matches('=')),
            registered_device_id: dev.id,
            expires_at,
            hotp_counter: 0,
            token_id: None,
        },
    )
    .await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(FactorStarted {
            id,
            kind: Kind::SecurityKey,
            secret: String::new(),
            otpauth_uri: String::new(),
            expires_at,
            serial: None,
        }),
    ))
}

/// A pending factor from a hardware token assigned to the device's user. Only a person's holder
/// can have tokens (a local account without a device user can't). An unknown serial, one assigned
/// to someone else and one already in use all get the same `unknown_token` answer.
async fn start_token(
    st: AppState,
    dev: devices::DeviceIdentity,
    b: &FactorStart,
    serial: &str,
) -> ApiResult<(StatusCode, Json<FactorStarted>)> {
    check_len("serial", Some(serial), 64)?;
    let kek = kek(&st)?;
    db::drop_stale(&st.pool).await?;
    let primary = primary_user(&st, dev.id).await?;
    let mut tx = st.pool.begin().await?;
    let holder = db::holder_for(&mut tx, dev.tenant_id, dev.id, b.account.trim(), primary).await?;
    let unknown = || ApiError::Forbidden {
        code: "unknown_token",
        message: "no free token with that serial number is assigned to you",
    };
    let user = holder.end_user_id.ok_or_else(unknown)?;
    let t = db::token_for_start(&mut tx, dev.tenant_id, user, serial)
        .await?
        .ok_or_else(unknown)?;
    let seed = kek
        .open(
            &db::token_aad(t.id),
            t.secret_sealed.as_deref().unwrap_or_default(),
        )
        .map_err(|_| ApiError::Internal(anyhow::anyhow!("sealed token seed")))?;
    let id = Uuid::now_v7();
    let sealed = kek.seal(&aad(id), &seed);
    let expires_at = Utc::now() + Duration::minutes(sf::PENDING_MINUTES);
    let kind = Kind::parse(&t.kind);
    let label = if b.label.trim().is_empty() {
        format!("Token {}", t.serial)
    } else {
        b.label.trim().to_string()
    };
    db::insert_pending(
        &mut tx,
        &db::NewFactor {
            id,
            tenant_id: dev.tenant_id,
            holder_id: holder.id,
            kind: kind.as_str(),
            label: &label,
            secret_sealed: Some(&sealed),
            credential_id: None,
            public_key: None,
            registered_device_id: dev.id,
            expires_at,
            hotp_counter: t.counter,
            token_id: Some(t.id),
        },
    )
    .await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(FactorStarted {
            id,
            kind,
            secret: String::new(),
            otpauth_uri: String::new(),
            expires_at,
            serial: Some(t.serial),
        }),
    ))
}

/// `POST /device/v1/factors/{id}/confirm`
pub async fn confirm(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    Path(id): Path<Uuid>,
    Json(b): Json<FactorConfirm>,
) -> ApiResult<Json<FactorConfirmed>> {
    check_account(&b.account)?;
    check_len("code", Some(&b.code), 16)?;
    let kek = kek(&st)?;
    let mut tx = st.pool.begin().await?;
    let f = own_factor(&mut tx, &dev, id, &b.account).await?;
    if f.status != "pending"
        || f.registered_device_id != Some(dev.id)
        || f.expires_at.is_none_or(|e| e <= Utc::now())
    {
        return Err(NOT_FOUND);
    }
    let kind = Kind::parse(&f.kind);
    let counter = if kind == Kind::SecurityKey {
        // Made on this device a moment ago (start_key); nothing to check a code against.
        f.public_key.as_ref().map(|_| 0)
    } else {
        let secret = kek
            .open(&aad(id), f.secret_sealed.as_deref().unwrap_or_default())
            .map_err(|_| ApiError::Internal(anyhow::anyhow!("sealed factor secret")))?;
        let secret = String::from_utf8(secret)
            .map_err(|_| ApiError::Internal(anyhow::anyhow!("factor secret")))?;
        match kind {
            Kind::Totp => sf::check_totp(&secret, &b.code, Utc::now().timestamp(), 0).map(|_| 0),
            Kind::Hotp => {
                sf::check_hotp(&secret, &b.code, f.hotp_counter.max(0) as u64).map(|c| c as i64)
            }
            _ => None,
        }
    };
    let Some(counter) = counter else {
        return Err(ApiError::Forbidden {
            code: "wrong_code",
            message: "that code is not right; check the time on the phone and try again",
        });
    };
    if !db::activate(&mut tx, id, counter).await? {
        return Err(NOT_FOUND);
    }
    let mut recovery_codes = vec![];
    if db::active_count(&mut tx, f.holder_id).await? == 1 {
        let (codes, hashes) = sf::new_recovery_codes();
        db::replace_recovery(&mut tx, dev.tenant_id, f.holder_id, &hashes).await?;
        recovery_codes = codes;
    }
    audit::append(
        &mut tx,
        dev.tenant_id,
        &format!("device:{}", dev.id),
        "signin_factor.added",
        &format!("signin_factor:{id}"),
        json!({"kind": f.kind, "holder_id": f.holder_id, "account": b.account,
               "token_id": f.token_id,
               "recovery_codes_issued": !recovery_codes.is_empty()}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(FactorConfirmed { id, recovery_codes }))
}

/// `DELETE /device/v1/factors/{id}`
pub async fn remove(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    Path(id): Path<Uuid>,
    Json(b): Json<FactorRemove>,
) -> ApiResult<StatusCode> {
    check_account(&b.account)?;
    let mut tx = st.pool.begin().await?;
    let f = own_factor(&mut tx, &dev, id, &b.account).await?;
    let actor = format!("device:{}", dev.id);
    if db::remove(&mut tx, id, &actor, "removed by the person")
        .await?
        .is_some()
    {
        audit::append(
            &mut tx,
            dev.tenant_id,
            &actor,
            "signin_factor.removed",
            &format!("signin_factor:{id}"),
            json!({"kind": f.kind, "holder_id": f.holder_id, "account": b.account}),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /device/v1/factors`
pub async fn list(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
) -> ApiResult<Json<DeviceFactors>> {
    let bindings = db::bindings_of_device(&st.pool, dev.id).await?;
    let mut accounts: HashMap<Uuid, Vec<String>> = HashMap::new();
    for b in &bindings {
        accounts
            .entry(b.holder_id)
            .or_default()
            .push(b.account.clone());
    }
    let ids: Vec<Uuid> = accounts.keys().copied().collect();
    if ids.is_empty() {
        return Ok(Json(DeviceFactors::default()));
    }
    let holders = db::holders(&st.pool, &ids).await?;
    let factors = db::factors_of(&st.pool, &ids, false).await?;
    let recovery = db::recovery_of(&st.pool, &ids).await?;
    let names: HashMap<Uuid, String> = sqlx::query_as::<_, (Uuid, String)>(
        "SELECT id, COALESCE(NULLIF(display_name, ''), username) FROM end_users WHERE id = ANY($1)",
    )
    .bind(
        holders
            .iter()
            .filter_map(|h| h.end_user_id)
            .collect::<Vec<_>>(),
    )
    .fetch_all(&st.pool)
    .await?
    .into_iter()
    .collect();
    let need_kek = factors.iter().any(|f| f.secret_sealed.is_some());
    let kek = if need_kek { Some(kek(&st)?) } else { None };
    let mut out = vec![];
    for h in holders {
        let mut fs = vec![];
        for f in factors.iter().filter(|f| f.holder_id == h.id) {
            let secret = match (&f.secret_sealed, kek) {
                (Some(s), Some(k)) => Some(
                    String::from_utf8(k.open(&aad(f.id), s).map_err(|_| {
                        ApiError::Internal(anyhow::anyhow!("sealed factor secret"))
                    })?)
                    .map_err(|_| ApiError::Internal(anyhow::anyhow!("factor secret")))?,
                ),
                _ => None,
            };
            fs.push(DeviceFactor {
                id: f.id,
                kind: Kind::parse(&f.kind),
                label: f.label.clone(),
                secret,
                counter: f.hotp_counter.max(0) as u64,
                credential_id: f.credential_id.clone(),
                public_key: f.public_key.clone(),
                created_at: f.created_at,
            });
        }
        out.push(Holder {
            id: h.id,
            end_user_id: h.end_user_id,
            display_name: h
                .end_user_id
                .and_then(|u| names.get(&u).cloned())
                .or(h.account.clone())
                .unwrap_or_default(),
            accounts: accounts.remove(&h.id).unwrap_or_default(),
            factors: fs,
            recovery: recovery
                .iter()
                .filter(|r| r.holder_id == h.id)
                .map(|r| RecoveryHash {
                    id: r.id,
                    hash: r.hash.clone(),
                })
                .collect(),
            grace_from: h.grace_from,
        });
    }
    Ok(Json(DeviceFactors { holders: out }))
}

/// `POST /device/v1/factors/usage`
pub async fn usage(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    Json(b): Json<FactorUsage>,
) -> ApiResult<StatusCode> {
    if b.hotp.len() + b.used.len() + b.recovery_used.len() > 500 {
        return Err(ApiError::BadRequest("too many entries".into()));
    }
    let actor = format!("device:{}", dev.id);
    let mut tx = st.pool.begin().await?;
    for c in &b.hotp {
        db::raise_counter(&mut tx, dev.id, c.id, c.counter.min(i64::MAX as u64) as i64).await?;
    }
    for u in &b.used {
        db::mark_used(&mut tx, dev.id, u.id, u.at.min(Utc::now())).await?;
    }
    for r in &b.recovery_used {
        if let Some(holder) = db::recovery_used(&mut tx, dev.id, r.id, r.at.min(Utc::now())).await?
        {
            audit::append(
                &mut tx,
                dev.tenant_id,
                &actor,
                "signin_factor.recovery_used",
                &format!("signin_recovery_code:{}", r.id),
                json!({"holder_id": holder, "account": r.account}),
            )
            .await?;
        }
    }
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
