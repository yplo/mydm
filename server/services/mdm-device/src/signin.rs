// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Device side of the sign-in broker (contract §34; docs/design/identity-sso-and-sign-in-security.md,
//! "One web sign-in for every device flow (the sign-in broker)" and "Device enrollment").
//!
//! A device asks for a sign-in request: before enrollment with an enrollment token
//! (`/enroll/signin-requests`, polled with the poll key it gets once), or as an enrolled device
//! (`/signin-requests`). It shows the code and `<console>/s/<code>`; the person signs in there
//! (`mdm-api` `signin_page`) and approves. The next poll hands out a one-time ticket (2 minutes)
//! with who signed in; the device enrolls with it (`enroll`, `signin_ticket`) or, when enrolled,
//! uses it at `/signin-tickets` to be assigned to that person. The identity provider's tokens
//! never reach the device. Requests made with a token check it but don't use it up; the
//! enrollment with the ticket does.

use crate::{AppState, AuthedDevice};
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use chrono::{Duration, Utc};
use mdm_core::api::{
    SigninRequestCreate, SigninRequestCreated, SigninRequestStatus, SigninTicketUse, SigninUser,
};
use mdm_core::{secrets, signin as codes, Platform};
use mdm_db::{audit, devices, end_users, signin, tokens};
use mdm_http::{bearer, check_len, ApiError, ApiResult};
use serde_json::json;
use sqlx::PgConnection;
use uuid::Uuid;

/// Open requests one device or one enrollment token may have at a time.
const MAX_OPEN: i64 = 5;
/// How often devices poll.
const POLL_SECS: u32 = 3;

struct New<'a> {
    tenant_id: Uuid,
    purpose: &'a str,
    device_id: Option<Uuid>,
    token_id: Option<Uuid>,
    platform: &'a str,
    actor: String,
}

async fn new_request(
    st: &AppState,
    n: New<'_>,
    b: &SigninRequestCreate,
) -> ApiResult<SigninRequestCreated> {
    let base = st.signin_url.as_deref().ok_or_else(|| {
        ApiError::Unavailable("sign-in requests need MDM_CONSOLE_URL on the server".into())
    })?;
    check_len("hostname", b.hostname.as_deref(), 255)?;
    check_len("os_version", b.os_version.as_deref(), 255)?;
    check_len("serial", b.serial.as_deref(), 255)?;
    if let Some(uri) = &b.redirect_uri {
        if !codes::is_loopback_redirect(uri) {
            return Err(ApiError::BadRequest(
                "`redirect_uri` must be http://127.0.0.1:<port>/…, http://[::1]:<port>/… or http://localhost:<port>/…".into(),
            ));
        }
    }
    if signin::count_open(&st.pool, n.device_id, n.token_id).await? >= MAX_OPEN {
        return Err(ApiError::TooManyRequests(
            "too many sign-in requests are open; finish or wait for one".into(),
        ));
    }
    let poll_key = secrets::generate_secret("mdmsrq");
    let expires_at = Utc::now() + Duration::minutes(codes::REQUEST_MINUTES);
    let mut tx = st.pool.begin().await?;
    let mut made = None;
    for _ in 0..5 {
        let code = codes::new_code();
        made = signin::create(
            &mut tx,
            &signin::NewRequest {
                tenant_id: n.tenant_id,
                code: &code,
                purpose: n.purpose,
                device_id: n.device_id,
                enrollment_token_id: n.token_id,
                platform: n.platform,
                hostname: b.hostname.as_deref(),
                os_version: b.os_version.as_deref(),
                serial: b.serial.as_deref(),
                poll_hash: &secrets::hash_secret(&poll_key),
                redirect_uri: b.redirect_uri.as_deref(),
                expires_at,
            },
        )
        .await?;
        if made.is_some() {
            break;
        }
    }
    let r = made.ok_or_else(|| ApiError::Unavailable("no free code; try again".into()))?;
    audit::append(
        &mut tx,
        n.tenant_id,
        &n.actor,
        "signin_request.created",
        &format!("signin_request:{}", r.id),
        json!({"purpose": r.purpose, "device_id": r.device_id, "enrollment_token_id": r.enrollment_token_id,
            "platform": r.platform, "hostname": r.hostname}),
    )
    .await?;
    tx.commit().await?;
    Ok(SigninRequestCreated {
        id: r.id,
        url: format!("{base}/s/{}", r.code),
        code: r.code,
        expires_at: r.expires_at,
        poll_key: (n.purpose == "enroll").then_some(poll_key),
        interval_secs: POLL_SECS,
    })
}

/// `POST /device/v1/enroll/signin-requests`: before enrollment, with an enrollment token.
pub async fn create_for_enrollment(
    State(st): State<AppState>,
    Json(b): Json<SigninRequestCreate>,
) -> ApiResult<(StatusCode, Json<SigninRequestCreated>)> {
    if !matches!(b.purpose.as_str(), "" | "enroll") {
        return Err(ApiError::BadRequest(
            "before enrollment, `purpose` is `enroll`".into(),
        ));
    }
    let platform = b
        .platform
        .filter(|p| *p != Platform::Unknown)
        .ok_or_else(|| {
            ApiError::BadRequest("`platform` must be windows, linux, android or freebsd".into())
        })?;
    let token = b.enrollment_token.as_deref().unwrap_or_default();
    if token.is_empty() || token.len() > 200 {
        return Err(ApiError::BadRequest(
            "`enrollment_token` is required".into(),
        ));
    }
    let (token_id, tenant_id) = tokens::check(
        &st.pool,
        &secrets::hash_secret_all(&mdm_core::pairing::token_as_stored(token)),
        platform.as_str(),
    )
    .await?
    .ok_or(ApiError::Forbidden {
        code: "enrollment_denied",
        message: "the enrollment token is not valid for this device",
    })?;
    let r = new_request(
        &st,
        New {
            tenant_id,
            purpose: "enroll",
            device_id: None,
            token_id: Some(token_id),
            platform: platform.as_str(),
            actor: format!("enrollment_token:{token_id}"),
        },
        &b,
    )
    .await?;
    Ok((StatusCode::CREATED, Json(r)))
}

/// `POST /device/v1/signin-requests`: an enrolled device asks for its user to sign in.
pub async fn create(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    Json(b): Json<SigninRequestCreate>,
) -> ApiResult<(StatusCode, Json<SigninRequestCreated>)> {
    if !matches!(b.purpose.as_str(), "" | "bind_user") {
        return Err(ApiError::BadRequest(
            "an enrolled device asks with `purpose` `bind_user`".into(),
        ));
    }
    let platform: String = sqlx::query_scalar("SELECT platform FROM devices WHERE id = $1")
        .bind(dev.id)
        .fetch_one(&st.pool)
        .await?;
    let r = new_request(
        &st,
        New {
            tenant_id: dev.tenant_id,
            purpose: "bind_user",
            device_id: Some(dev.id),
            token_id: None,
            platform: &platform,
            actor: format!("device:{}", dev.id),
        },
        &b,
    )
    .await?;
    Ok((StatusCode::CREATED, Json(r)))
}

/// `GET /device/v1/enroll/signin-requests/{id}` with `Authorization: Bearer <poll key>`.
pub async fn poll_for_enrollment(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> ApiResult<Json<SigninRequestStatus>> {
    let key = bearer(&headers).ok_or(ApiError::Unauthorized)?;
    let r = signin::get(&st.pool, id)
        .await?
        .filter(|r| r.purpose == "enroll")
        .filter(|r| secrets::hash_secret_all(key).contains(&r.poll_hash))
        .ok_or(ApiError::Unauthorized)?;
    Ok(Json(status(&st, r).await?))
}

/// `GET /device/v1/signin-requests/{id}`: a request of this device.
pub async fn poll(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<SigninRequestStatus>> {
    let r = signin::get(&st.pool, id)
        .await?
        .filter(|r| r.device_id == Some(dev.id))
        .ok_or(ApiError::NotFound)?;
    Ok(Json(status(&st, r).await?))
}

pub(crate) fn user_of(r: &signin::Request) -> SigninUser {
    SigninUser {
        id: None,
        subject: r.idp_subject.clone().unwrap_or_default(),
        display_name: r.display_name.clone().unwrap_or_default(),
        upn: r.upn.clone(),
        email: r.email.clone(),
        groups: r.groups.clone(),
    }
}

/// The request's state; the first answer after the approval carries the ticket (once).
async fn status(st: &AppState, r: signin::Request) -> ApiResult<SigninRequestStatus> {
    signin::sweep(&st.pool).await?;
    let r = signin::get(&st.pool, r.id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if r.status == "approved" && r.ticket_hash.is_none() {
        let ticket = secrets::generate_secret("mdmtkt");
        let expires = Utc::now() + Duration::seconds(codes::TICKET_SECS);
        let mut tx = st.pool.begin().await?;
        let issued =
            signin::issue_ticket(&mut tx, r.id, &secrets::hash_secret(&ticket), expires).await?;
        tx.commit().await?;
        if let Some(m) = issued {
            return Ok(SigninRequestStatus {
                status: m.status.clone(),
                ticket: Some(ticket),
                ticket_expires_at: m.ticket_expires_at,
                user: Some(user_of(&m)),
            });
        }
    }
    Ok(SigninRequestStatus {
        status: r.status,
        ticket: None,
        ticket_expires_at: r.ticket_expires_at,
        user: None,
    })
}

/// The ticket refusal: unknown, used, expired or for another device look the same.
pub(crate) const BAD_TICKET: ApiError = ApiError::Forbidden {
    code: "signin_ticket_invalid",
    message: "the sign-in ticket is not valid for this device",
};

/// Use a ticket inside the caller's transaction: the approved request it belongs to, moved to
/// `used`. The caller checks it belongs to the device and rolls back otherwise, so a ticket
/// tried on the wrong device stays usable on the right one until it expires.
pub async fn take_ticket(conn: &mut PgConnection, ticket: &str) -> ApiResult<signin::Request> {
    if ticket.is_empty() || ticket.len() > 200 {
        return Err(BAD_TICKET);
    }
    signin::take_ticket(conn, &secrets::hash_secret_all(ticket))
        .await?
        .ok_or(BAD_TICKET)
}

/// Whether an enrollment request's device matches the request the ticket was made for.
pub fn ticket_fits_enrollment(
    r: &signin::Request,
    platform: &str,
    serial: Option<&str>,
    hostname: Option<&str>,
) -> ApiResult<()> {
    let same = |a: Option<&str>, b: Option<&str>| a.map(str::trim) == b.map(str::trim);
    if r.purpose != "enroll"
        || r.platform != platform
        || !same(r.serial.as_deref(), serial)
        || !same(r.hostname.as_deref(), hostname)
    {
        return Err(BAD_TICKET);
    }
    Ok(())
}

/// The person on a used ticket becomes (or updates) a device user, and the device's user.
pub async fn assign_user(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    r: &signin::Request,
) -> ApiResult<SigninUser> {
    let mut user = user_of(r);
    let actor = format!("device:{device_id}");
    let (id, created) = end_users::upsert_from_idp(
        conn,
        tenant_id,
        &end_users::IdpPerson {
            subject: &user.subject,
            display_name: &user.display_name,
            upn: user.upn.as_deref(),
            email: user.email.as_deref(),
            groups: &user.groups,
        },
        &actor,
    )
    .await?;
    if created {
        audit::append(
            conn,
            tenant_id,
            &actor,
            "end_user.create",
            &format!("end_user:{id}"),
            json!({"source": "idp", "subject": user.subject, "upn": user.upn, "signin_request_id": r.id}),
        )
        .await?;
    }
    devices::set_primary_user(conn, tenant_id, device_id, Some(id)).await?;
    audit::append(
        conn,
        tenant_id,
        &actor,
        "device.assign_user",
        &format!("device:{device_id}"),
        json!({"primary_user_id": id, "reason": "signin", "signin_request_id": r.id,
            "groups": user.groups}),
    )
    .await?;
    audit::append(
        conn,
        tenant_id,
        &actor,
        "signin_request.used",
        &format!("signin_request:{}", r.id),
        json!({"purpose": r.purpose, "device_id": device_id, "end_user_id": id}),
    )
    .await?;
    user.id = Some(id);
    Ok(user)
}

/// `POST /device/v1/signin-tickets`: an enrolled device uses the ticket of its own `bind_user`
/// request; the person becomes the device's user.
pub async fn use_ticket(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    Json(b): Json<SigninTicketUse>,
) -> ApiResult<Json<SigninUser>> {
    let mut tx = st.pool.begin().await?;
    let r = take_ticket(&mut tx, &b.ticket).await?;
    if r.purpose != "bind_user" || r.device_id != Some(dev.id) || r.tenant_id != dev.tenant_id {
        return Err(BAD_TICKET); // rolled back: the ticket stays unused
    }
    let user = assign_user(&mut tx, dev.tenant_id, dev.id, &r).await?;
    tx.commit().await?;
    Ok(Json(user))
}
