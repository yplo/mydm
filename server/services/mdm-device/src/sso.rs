// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Device side of silent single sign-on (contract §41;
//! docs/design/identity-sso-and-sign-in-security.md, "Silent SSO on managed devices
//! (device-bound)" and "The OS sign-in starts the SSO session").
//!
//! - `POST /device/v1/sso/session`: an account is signed in to the OS; start its SSO session or
//!   keep it.
//! - `POST /device/v1/sso/session/end`: the OS session ended, another user took the screen, or
//!   the person signed out of work apps in the tray.
//! - `POST /device/v1/sso/certificate`: a device-user certificate (7 days) for a key the person's
//!   own key store holds. Only while a session is live.
//! - `POST /device/v1/sso/challenge` and `/sso/factor`: the code or security key the person just
//!   used at the OS sign-in, checked here by the server itself.
//!
//! The agent names the local account from the OS, and the server decides whose it is from its own
//! records (`device_sso_person`): a device can't sign in as somebody by naming them. What the
//! session says about the sign-in (`amr`) comes from the server's own checks; what only the
//! device checked is marked as such. Never log, audit or store a code. Security path: review
//! needed.

use crate::user_signin::{limits, merged_setting, require_cert_if_issued, PeerCert};
use crate::{certs, AppState, AuthedDevice};
use axum::{extract::State, http::StatusCode, Json};
use base64::Engine as _;
use chrono::{DateTime, Duration, Utc};
use mdm_core::device_sso::{
    self as wire, CertificateRequest, CertificateResponse, ChallengeRequest, ChallengeResponse,
    EndReason, FactorProof, FactorResult, SessionEnd, SessionRequest, SessionResponse,
    SessionState, AMR_DEVICE, AMR_DEVICE_MFA,
};
use mdm_db::{audit, device_sso as db, devices, pki, signin_factors};
use mdm_http::{ApiError, ApiResult};
use serde_json::json;
use sqlx::PgConnection;
use uuid::Uuid;

/// Certificates one device may ask for in a day (several people, renewals, a lost key store).
const CERTS_PER_DAY: i64 = 20;
/// An OS session older than this counts as signed in this long ago.
const MAX_AGE_DAYS: u64 = 60;

/// Silent sign-on is on for this server and this device.
struct On {
    idle_minutes: i64,
    /// The person's account page with their apps.
    apps_url: String,
}

async fn on(st: &AppState, dev: &devices::DeviceIdentity) -> ApiResult<Option<On>> {
    let v = st.settings.get(&st.pool, dev.tenant_id).await?;
    if v.str("sso.mode") != "mydm" || !v.bool("sso.device_signin") {
        return Ok(None);
    }
    let Some(base) = st.signin_url.as_deref() else {
        return Ok(None);
    };
    let device = devices::get(&st.pool, dev.tenant_id, dev.id)
        .await?
        .ok_or(ApiError::Unauthorized)?;
    let setting = merged_setting(st, dev.tenant_id, &device, wire::SETTING, "")
        .await?
        .and_then(|v| serde_json::from_value::<wire::Setting>(v).ok())
        .filter(|s| s.enabled);
    Ok(setting.map(|_| On {
        idle_minutes: v.int("sso.session_idle_hours") * 60,
        apps_url: format!("{base}/sso/account"),
    }))
}

const OFF: ApiError = ApiError::Forbidden {
    code: "device_sso_off",
    message: "silent sign-on is not on for this device",
};

fn account_of(a: &str) -> ApiResult<String> {
    let a = a.trim();
    if a.is_empty() || a.chars().count() > 256 || a.chars().any(char::is_control) {
        return Err(ApiError::BadRequest("`account` is not valid".into()));
    }
    Ok(a.to_lowercase())
}

fn check_os_session(s: &str) -> ApiResult<()> {
    if s.is_empty() || s.len() > 200 || s.chars().any(char::is_control) {
        return Err(ApiError::BadRequest("`os_session` is not valid".into()));
    }
    Ok(())
}

/// Something the server checked itself for this account just now; the next session start or
/// refresh uses it up.
pub(crate) async fn proved(
    conn: &mut PgConnection,
    dev: &devices::DeviceIdentity,
    end_user_id: Uuid,
    account: &str,
    method: &str,
) -> ApiResult<()> {
    db::add_proof(
        conn,
        dev.tenant_id,
        dev.id,
        end_user_id,
        &account.to_lowercase(),
        method,
        wire::PROOF_MINUTES,
    )
    .await?;
    Ok(())
}

/// What an ended session means for the same OS session: may it start again?
#[derive(Debug, PartialEq, Eq)]
enum Again {
    ByItself,
    /// The person signed out of work apps; only when they ask.
    WhenAsked,
    /// Somebody else ended it; the next OS sign-in starts a new one.
    Never,
}

fn again(reason: &str) -> Again {
    match reason {
        "os_signout"
        | "switched"
        | "idle"
        | "not_allowed"
        | "sso_off"
        | "device_signin_off"
        | "emergency_key_rotation" => Again::ByItself,
        "tray" | "signed_out" | "signed_out_everywhere" => Again::WhenAsked,
        _ => Again::Never,
    }
}

fn add(amr: &mut Vec<String>, m: &str) {
    if !amr.iter().any(|a| a == m) {
        amr.push(m.to_string());
    }
}

/// The session's factors and time after what was proved since.
fn with_proofs(
    mut amr: Vec<String>,
    mut auth_time: DateTime<Utc>,
    proofs: &[db::Proof],
    device_factor: Option<DateTime<Utc>>,
) -> (Vec<String>, DateTime<Utc>) {
    for p in proofs {
        let (Some(m), Some(at)) = (p.method.as_deref(), p.proved_at) else {
            continue;
        };
        add(&mut amr, m);
        if matches!(m, "otp" | "hwk" | "rec") {
            add(&mut amr, "mfa");
            // Only a factor makes the sign-in newer; an unlock with the password alone doesn't.
            auth_time = auth_time.max(at);
        }
    }
    if let Some(at) = device_factor {
        add(&mut amr, AMR_DEVICE_MFA);
        auth_time = auth_time.max(at);
    }
    if amr.iter().any(|a| a == "mfa") {
        amr.retain(|a| a != AMR_DEVICE_MFA);
    }
    (amr, auth_time)
}

async fn ended(
    conn: &mut PgConnection,
    dev: &devices::DeviceIdentity,
    s: &db::DeviceSession,
    reason: &str,
) -> ApiResult<()> {
    if db::end(conn, dev.tenant_id, s.id, reason).await? {
        audit::append(
            conn,
            dev.tenant_id,
            &format!("device:{}", dev.id),
            "sso.device_session_ended",
            &format!("end_user:{}", s.end_user_id),
            json!({"device_id": dev.id, "session_id": s.id, "reason": reason}),
        )
        .await?;
    }
    Ok(())
}

fn only(state: SessionState) -> SessionResponse {
    SessionResponse {
        state,
        ..Default::default()
    }
}

/// Start or keep the SSO session of an account signed in to the OS (contract §41).
pub async fn session(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    cert: PeerCert,
    Json(req): Json<SessionRequest>,
) -> ApiResult<Json<SessionResponse>> {
    require_cert_if_issued(&st, &dev, &cert).await?;
    let account = account_of(&req.account)?;
    check_os_session(&req.os_session)?;
    let Some(on) = on(&st, &dev).await? else {
        return Ok(Json(only(SessionState::Off)));
    };
    let now = Utc::now();
    let ago = |s: u64| now - Duration::seconds(s.min(86_400 * MAX_AGE_DAYS) as i64);
    let mut tx = st.pool.begin().await?;
    db::lock_account(&mut tx, dev.id, &account).await?;
    let mut live = db::live(&mut tx, dev.id, &account).await?;
    let person = db::person_of(&mut tx, dev.id, &account).await?;
    let allowed = match person {
        Some(p) => db::allowed(&mut tx, dev.id, p, &account).await?,
        None => false,
    };
    let Some(person) = person.filter(|_| allowed) else {
        if let Some(s) = &live {
            ended(&mut tx, &dev, s, "not_allowed").await?;
        }
        tx.commit().await?;
        if person.is_none() {
            return Ok(Json(only(SessionState::NotLinked)));
        }
        let mut r = only(SessionState::NotAllowed);
        r.message =
            Some("This device or account may not sign in to work apps right now. Ask IT.".into());
        return Ok(Json(r));
    };
    if let Some(s) = live.take() {
        if s.end_user_id != person {
            ended(&mut tx, &dev, &s, "not_allowed").await?;
        } else if s.os_session != req.os_session {
            ended(&mut tx, &dev, &s, "os_signout").await?;
        } else if s.last_seen_at < now - Duration::minutes(on.idle_minutes) {
            ended(&mut tx, &dev, &s, "idle").await?;
        } else {
            live = Some(s);
        }
    }
    // An earlier session of this OS session that ended.
    let before = match &live {
        Some(_) => None,
        None => db::latest(&mut tx, dev.id, &account, &req.os_session)
            .await?
            .filter(|b| b.end_user_id == person),
    };
    if let Some(reason) = before.as_ref().and_then(|b| b.ended_reason.as_deref()) {
        let state = match again(reason) {
            Again::ByItself => None,
            Again::WhenAsked if req.again => None,
            Again::WhenAsked => Some(SessionState::SignedOut),
            Again::Never => Some(SessionState::Ended),
        };
        if let Some(state) = state {
            let mut r = only(state);
            fill(&mut tx, &dev, &on, person, &account, &mut r).await?;
            tx.commit().await?;
            return Ok(Json(r));
        }
    }
    let proofs = db::take_proofs(&mut tx, dev.id, person, &account).await?;
    let device_factor = req.device_factor_secs_ago.map(ago);
    let s = match &live {
        Some(s) => {
            let (amr, at) = with_proofs(s.amr.clone(), s.auth_time, &proofs, device_factor);
            db::keep(&mut tx, s.id, &amr, at).await?
        }
        None => {
            let (amr, at) = match &before {
                Some(b) => (b.amr.clone(), b.auth_time),
                None => {
                    let mut amr = vec![AMR_DEVICE.to_string()];
                    if account.contains('@') {
                        // A directory account: its provider checked the sign-in, not MyDM.
                        amr.push("fed".into());
                    }
                    (amr, ago(req.signed_in_secs_ago.unwrap_or(0)))
                }
            };
            let (amr, at) = with_proofs(amr, at, &proofs, device_factor);
            let s = db::start(
                &mut tx,
                dev.tenant_id,
                dev.id,
                person,
                &account,
                &req.os_session,
                &amr,
                at,
            )
            .await?;
            audit::append(
                &mut tx,
                dev.tenant_id,
                &format!("device:{}", dev.id),
                "sso.device_session_started",
                &format!("end_user:{person}"),
                json!({"device_id": dev.id, "session_id": s.id, "account": account, "amr": s.amr,
                       "auth_time": s.auth_time, "again": before.is_some()}),
            )
            .await?;
            s
        }
    };
    let mut r = only(SessionState::Active);
    r.session_id = Some(s.id);
    r.amr = s.amr;
    fill(&mut tx, &dev, &on, person, &account, &mut r).await?;
    tx.commit().await?;
    Ok(Json(r))
}

/// Who the person is, where their apps are and which certificates still count.
async fn fill(
    conn: &mut PgConnection,
    dev: &devices::DeviceIdentity,
    on: &On,
    person: Uuid,
    account: &str,
    r: &mut SessionResponse,
) -> ApiResult<()> {
    if let Some(p) = mdm_db::user_signin::find_by_id(conn, dev.tenant_id, person).await? {
        r.username = Some(p.username);
        r.display_name = Some(p.display_name).filter(|d| !d.is_empty());
    }
    r.apps_url = Some(on.apps_url.clone());
    r.certificates = db::live_certificates(conn, dev.id, person, account).await?;
    Ok(())
}

/// End an account's SSO session: OS sign-out, user switch or **Sign out of work apps**
/// (contract §41). Works whatever the settings say now: ending is always right.
pub async fn end(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    cert: PeerCert,
    Json(req): Json<SessionEnd>,
) -> ApiResult<StatusCode> {
    require_cert_if_issued(&st, &dev, &cert).await?;
    let account = account_of(&req.account)?;
    check_os_session(&req.os_session)?;
    let mut tx = st.pool.begin().await?;
    db::lock_account(&mut tx, dev.id, &account).await?;
    // A late message about an older OS session says nothing about the one after it.
    let latest = db::live(&mut tx, dev.id, &account).await?;
    let ours = latest
        .as_ref()
        .is_none_or(|s| s.os_session == req.os_session);
    if let Some(s) = latest.filter(|_| ours) {
        ended(&mut tx, &dev, &s, req.reason.as_str()).await?;
    }
    if ours && (req.reason == EndReason::Tray || req.revoke_certificates) {
        let n =
            db::revoke_certificates(&mut tx, dev.id, &account, None, req.reason.as_str()).await?;
        if n > 0 {
            audit::append(
                &mut tx,
                dev.tenant_id,
                &format!("device:{}", dev.id),
                "sso.device_certificate_revoked",
                &format!("device:{}", dev.id),
                json!({"account": account, "certificates": n, "reason": req.reason.as_str()}),
            )
            .await?;
        }
    }
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Issue a device-user certificate for a key in the person's own key store (contract §41).
pub async fn certificate(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    cert: PeerCert,
    Json(req): Json<CertificateRequest>,
) -> ApiResult<Json<CertificateResponse>> {
    require_cert_if_issued(&st, &dev, &cert).await?;
    let account = account_of(&req.account)?;
    check_os_session(&req.os_session)?;
    let on = on(&st, &dev).await?.ok_or(OFF)?;
    let csr = certs::csr_der(&req.csr)?;
    if csr.len() > 4096 {
        return Err(ApiError::BadRequest("`csr` is too long".into()));
    }
    let ca = pki::active(&st.pool, dev.tenant_id, "device_identity")
        .await?
        .ok_or_else(|| ApiError::Unavailable("no device identity CA is set up".into()))?;
    let kek = st
        .kek
        .as_ref()
        .ok_or_else(|| ApiError::Unavailable("MDM_KEK is not set".into()))?;
    let key = kek
        .unwrap(
            ca.key_kek_kid.as_deref().unwrap_or_default(),
            &format!("ca_key:{}:device_identity", dev.tenant_id),
            ca.key_wrapped.as_deref().unwrap_or_default(),
        )
        .map_err(|e| ApiError::Internal(anyhow::anyhow!(e)))?;
    let ca_pem = ca.cert_pem.clone().unwrap_or_default();
    let ca_der =
        mdm_pki::pem_to_der(&ca_pem).map_err(|e| ApiError::Internal(anyhow::anyhow!(e)))?;
    let mut tx = st.pool.begin().await?;
    db::lock_account(&mut tx, dev.id, &account).await?;
    let live = db::live(&mut tx, dev.id, &account)
        .await?
        .filter(|s| s.os_session == req.os_session);
    let session = match live {
        Some(s) => db::usable(&mut tx, dev.tenant_id, s.id, on.idle_minutes).await?,
        None => None,
    };
    let Some(s) = session else {
        return Err(ApiError::Forbidden {
            code: "no_session",
            message: "this account has no live SSO session",
        });
    };
    if db::certificates_today(&mut tx, dev.id).await? >= CERTS_PER_DAY {
        return Err(ApiError::TooManyRequests(
            "this device asked for too many certificates today".into(),
        ));
    }
    let issued = mdm_pki::issue_device_user_cert(
        &ca_der,
        &key,
        &csr,
        &dev.tenant_id.to_string(),
        &dev.id.to_string(),
        &s.end_user_id.to_string(),
        wire::CERT_DAYS,
        &mdm_pki::IssuerLinks::for_ca(mdm_http::tls::pki_base_url().as_deref(), &ca.id.to_string()),
    )
    .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    // The one before stays until its own end: a running browser keeps using the certificate it
    // picked. Anything older goes.
    db::revoke_older_certificates(&mut tx, dev.id, &account, s.end_user_id).await?;
    db::insert_certificate(
        &mut tx,
        &s,
        ca.id,
        &issued.sha256,
        &issued.serial_hex,
        req.key_protection.as_str(),
        issued.not_after,
    )
    .await?;
    audit::append(
        &mut tx,
        dev.tenant_id,
        &format!("device:{}", dev.id),
        "sso.device_certificate_issued",
        &format!("end_user:{}", s.end_user_id),
        json!({"device_id": dev.id, "account": account, "sha256": issued.sha256,
               "key_protection": req.key_protection.as_str(), "not_after": issued.not_after}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(CertificateResponse {
        chain: vec![mdm_pki::der_to_pem(&issued.der), ca_pem],
        sha256: issued.sha256,
        not_after: issued.not_after,
    }))
}

/// A challenge for the security key at the OS sign-in (contract §41).
pub async fn challenge(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    cert: PeerCert,
    Json(req): Json<ChallengeRequest>,
) -> ApiResult<Json<ChallengeResponse>> {
    require_cert_if_issued(&st, &dev, &cert).await?;
    let account = account_of(&req.account)?;
    on(&st, &dev).await?.ok_or(OFF)?;
    let mut tx = st.pool.begin().await?;
    let person = db::person_of(&mut tx, dev.id, &account)
        .await?
        .ok_or(ApiError::NotFound)?;
    let challenge =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>());
    let id =
        db::add_challenge(&mut tx, dev.tenant_id, dev.id, person, &account, &challenge).await?;
    tx.commit().await?;
    Ok(Json(ChallengeResponse { id, challenge }))
}

/// Check the code or security key the person just used at the OS sign-in (contract §41).
pub async fn factor(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    cert: PeerCert,
    Json(req): Json<FactorProof>,
) -> ApiResult<Json<FactorResult>> {
    require_cert_if_issued(&st, &dev, &cert).await?;
    let account = account_of(&req.account)?;
    on(&st, &dev).await?.ok_or(OFF)?;
    let lim = limits(&st, dev.tenant_id).await?;
    let mut tx = st.pool.begin().await?;
    db::lock_account(&mut tx, dev.id, &account).await?;
    let person = db::person_of(&mut tx, dev.id, &account)
        .await?
        .ok_or(ApiError::NotFound)?;
    if db::refused_factors(&mut tx, dev.id).await? >= lim.device_per_hour {
        return Err(ApiError::TooManyRequests(
            "too many refused factors from this device; try again later".into(),
        ));
    }
    let holder = signin_factors::holder_of_user(&st.pool, dev.tenant_id, person).await?;
    let factors = match &holder {
        Some(h) => signin_factors::factors_of(&st.pool, &[h.id], false).await?,
        None => vec![],
    };
    let method = match (&holder, &req.key, &req.code) {
        (Some(h), Some(k), _) => check_key(&mut tx, &dev, &account, person, h.id, &factors, k)
            .await?
            .then_some("hwk"),
        (Some(h), None, Some(code)) => check_code(&st, &mut tx, &dev, h.id, &factors, code)
            .await?
            .then_some("otp"),
        _ => None,
    };
    match method {
        Some(m) => proved(&mut tx, &dev, person, &account, m).await?,
        None => {
            mdm_db::user_signin::insert_event(
                &mut tx,
                dev.tenant_id,
                dev.id,
                Some(person),
                &account,
                "sso_factor_refused",
            )
            .await?
        }
    }
    tx.commit().await?;
    Ok(Json(FactorResult {
        accepted: method.is_some(),
    }))
}

/// A code from the person's authenticator app or token, each used once wherever it is used.
async fn check_code(
    st: &AppState,
    tx: &mut PgConnection,
    dev: &devices::DeviceIdentity,
    holder: Uuid,
    factors: &[signin_factors::Factor],
    code: &str,
) -> ApiResult<bool> {
    let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    if code.is_empty() || code.len() > 12 || !code.chars().all(|c| c.is_ascii_digit()) {
        return Ok(false);
    }
    let kek = st
        .kek
        .as_ref()
        .ok_or_else(|| ApiError::Unavailable("MDM_KEK is not set".into()))?;
    let now = Utc::now();
    for f in factors {
        let Some(secret) = f
            .secret_sealed
            .as_deref()
            .and_then(|s| kek.open(&format!("signin_factor:{}", f.id), s).ok())
            .and_then(|b| String::from_utf8(b).ok())
        else {
            continue;
        };
        if f.kind == "totp" {
            if let Some(step) =
                mdm_core::signin_factor::check_totp(&secret, &code, now.timestamp(), 0)
            {
                return Ok(mdm_db::sso::use_once(
                    &st.pool,
                    dev.tenant_id,
                    &format!("totp:{}:{step}", f.id),
                    now + Duration::minutes(10),
                )
                .await?);
            }
        } else if f.kind == "hotp" {
            if let Some(next) =
                mdm_core::signin_factor::check_hotp(&secret, &code, f.hotp_counter.max(0) as u64)
            {
                return Ok(
                    mdm_db::sso::hotp_used(tx, holder, f.id, f.hotp_counter, next as i64).await?,
                );
            }
        }
    }
    Ok(false)
}

/// A security key's signature over this server's challenge, which is spent whatever happens.
async fn check_key(
    tx: &mut PgConnection,
    dev: &devices::DeviceIdentity,
    account: &str,
    person: Uuid,
    holder: Uuid,
    factors: &[signin_factors::Factor],
    k: &wire::KeyProof,
) -> ApiResult<bool> {
    let b64 = |s: &str| {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(s.trim_end_matches('='))
            .ok()
    };
    let Some(c) = db::take_challenge(tx, k.challenge_id, dev.id, account)
        .await?
        .filter(|c| c.end_user_id == person)
    else {
        return Ok(false);
    };
    let cred = k.credential_id.trim_end_matches('=');
    let Some(f) = factors
        .iter()
        .find(|f| f.kind == "security_key" && f.credential_id.as_deref() == Some(cred))
    else {
        return Ok(false);
    };
    let (Some(hash), Some(pk), Some(ad), Some(sig)) = (
        c.challenge
            .as_deref()
            .and_then(b64)
            .and_then(|v| <[u8; 32]>::try_from(v).ok()),
        f.public_key.as_deref().and_then(b64),
        b64(&k.authenticator_data),
        b64(&k.signature),
    ) else {
        return Ok(false);
    };
    match mdm_core::fido::check_assertion(
        &pk,
        &mdm_core::fido::rp_id(&dev.tenant_id),
        &hash,
        &ad,
        &sig,
        u32::try_from(f.hotp_counter).unwrap_or(u32::MAX),
        false,
    ) {
        Ok(count) => {
            signin_factors::raise_counter(tx, dev.id, f.id, i64::from(count)).await?;
            mdm_db::sso::factor_used(tx, holder, f.id).await?;
            Ok(true)
        }
        Err(e) => {
            tracing::info!(device = %dev.id, error = %e, "a security key's signature was refused for SSO");
            Ok(false)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proof(method: &str, at: DateTime<Utc>) -> db::Proof {
        db::Proof {
            id: Uuid::nil(),
            end_user_id: Uuid::nil(),
            challenge: None,
            method: Some(method.into()),
            proved_at: Some(at),
        }
    }

    #[test]
    fn only_a_factor_makes_the_sign_in_newer() {
        let t0 = Utc::now() - Duration::hours(3);
        let t1 = Utc::now();
        let d = || vec!["device".to_string()];
        let (amr, at) = with_proofs(d(), t0, &[proof("pwd", t1)], None);
        assert_eq!(amr, ["device", "pwd"]);
        assert_eq!(at, t0);
        let (amr, at) = with_proofs(d(), t0, &[proof("otp", t1)], None);
        assert_eq!(amr, ["device", "otp", "mfa"]);
        assert_eq!(at, t1);
        // Checked by the device alone, then by the server too.
        let (amr, at) = with_proofs(d(), t0, &[], Some(t1));
        assert_eq!(amr, ["device", AMR_DEVICE_MFA]);
        assert_eq!(at, t1);
        let (amr, _) = with_proofs(amr, t0, &[proof("hwk", t1)], None);
        assert_eq!(amr, ["device", "hwk", "mfa"]);
    }

    #[test]
    fn who_ended_it_decides_whether_it_comes_back() {
        assert_eq!(again("switched"), Again::ByItself);
        assert_eq!(again("tray"), Again::WhenAsked);
        assert_eq!(again("ended_by_admin"), Again::Never);
        assert_eq!(again("anything new"), Again::Never);
    }
}
