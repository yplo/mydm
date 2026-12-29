// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The recovery path for expired device certificates and the CRLs (PLAN.md, "Expired certificates
//! and reconnecting" and "Built-in certificate authority").
//!
//! A device whose certificate has expired (for example after months offline) still proves it holds
//! the certificate's key in the TLS handshake. On `/device/v1/recover/*` the server then accepts that
//! certificate if this MDM issued it to the device, it isn't revoked and the device isn't retired:
//!
//! - within the grace window (180 days after expiry) the device gets a new certificate at once;
//! - after it, only once an admin let it back in (`mdm_db::reconnect`; the refused try is what the
//!   console shows): once, within 7 days;
//! - at any time it can collect pending **unenroll and wipe** commands (signed with the command key,
//!   so they don't depend on TLS) and acknowledge them, so unenrollment never gets stuck.
//!
//! Nothing else is reachable this way. Interim: `mdm-device` terminates TLS itself; the gateway takes
//! this over later (phase 8).

use crate::certs::{self, PeerCertSha256};
use crate::AppState;
use axum::{
    extract::{FromRequestParts, Path, Query, State},
    http::{header, request::Parts},
    response::{IntoResponse, Response},
    Json,
};
use chrono::{Duration, Utc};
use mdm_core::api::{AckRequest, AckResponse, RenewRequest, RenewResponse, SyncResponse};
use mdm_core::DeviceStatus;
use mdm_db::{audit, commands, devices, keys, pki, reconnect};
use mdm_http::{ApiError, ApiResult};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

/// Days after expiry in which an expired certificate can still be renewed.
pub const GRACE_DAYS: i64 = 180;
/// Commands a device can collect on the recovery path.
pub const RECOVERY_COMMANDS: &[&str] = &["unenroll", "wipe"];

pub struct RecoveringDevice {
    pub device: devices::DeviceIdentity,
    pub in_grace: bool,
    /// When the certificate it connects with ended.
    pub ended_at: chrono::DateTime<Utc>,
}

impl FromRequestParts<AppState> for RecoveringDevice {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, st: &AppState) -> Result<Self, Self::Rejection> {
        let sha = parts
            .extensions
            .get::<PeerCertSha256>()
            .ok_or(ApiError::Unauthorized)?
            .0
            .clone();
        let cert = pki::recoverable_device_cert(&st.pool, &sha)
            .await?
            .ok_or(ApiError::Unauthorized)?;
        let id = cert.device_id.ok_or(ApiError::Unauthorized)?;
        let d = devices::get(&st.pool, cert.tenant_id, id)
            .await?
            .ok_or(ApiError::Unauthorized)?;
        if d.status == DeviceStatus::Retired.as_str() {
            return Err(ApiError::Unauthorized);
        }
        Ok(RecoveringDevice {
            device: devices::DeviceIdentity {
                id: d.id,
                tenant_id: cert.tenant_id,
                status: d.status,
            },
            in_grace: Utc::now() < cert.not_after + Duration::days(GRACE_DAYS),
            ended_at: cert.not_after,
        })
    }
}

/// `POST /device/v1/recover/renew`: a new certificate for an expired one, within the grace window
/// or when an admin let the device back in.
pub async fn renew(
    State(st): State<AppState>,
    r: RecoveringDevice,
    address: Option<axum::Extension<axum::extract::ConnectInfo<std::net::SocketAddr>>>,
    Json(req): Json<RenewRequest>,
) -> ApiResult<Json<RenewResponse>> {
    let mut tx = st.pool.begin().await?;
    let let_in_by = if r.in_grace {
        None
    } else {
        reconnect::take(&mut tx, r.device.tenant_id, r.device.id).await?
    };
    if !r.in_grace && let_in_by.is_none() {
        let dev = &r.device;
        let ip = address.map(|a| a.0 .0.ip().to_canonical().to_string());
        if reconnect::note_try(&mut tx, dev.tenant_id, dev.id, ip.as_deref(), r.ended_at).await? {
            audit::append(
                &mut tx,
                dev.tenant_id,
                &format!("device:{}", dev.id),
                "device.reconnect_requested",
                &format!("device:{}", dev.id),
                json!({"certificate_ended_at": r.ended_at, "address": ip}),
            )
            .await?;
        }
        tx.commit().await?;
        return Err(ApiError::Forbidden {
            code: "reenrollment_needed",
            message: "the certificate expired too long ago; this device must be re-enrolled",
        });
    }
    let dev = r.device;
    let (chain, not_after) = certs::issue(&st, &mut tx, dev.tenant_id, dev.id, &req.csr)
        .await?
        .ok_or_else(|| ApiError::Unavailable("no device identity CA is set up".into()))?;
    audit::append(
        &mut tx,
        dev.tenant_id,
        &format!("device:{}", dev.id),
        "device.certificate.recover",
        &format!("device:{}", dev.id),
        json!({"not_after": not_after, "let_in_by": let_in_by}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(RenewResponse {
        certificate_chain: chain,
        not_after,
    }))
}

#[derive(Deserialize)]
pub struct KmQuery {
    #[serde(default)]
    km: Option<i64>,
}

/// `GET /device/v1/recover/commands?km=<held manifest>`: newer key manifests and the pending
/// unenroll and wipe commands, nothing else.
pub async fn commands_(
    State(st): State<AppState>,
    r: RecoveringDevice,
    Query(q): Query<KmQuery>,
) -> ApiResult<Json<SyncResponse>> {
    let dev = r.device;
    let key_manifests = keys::manifests_after(&st.pool, dev.tenant_id, q.km.unwrap_or(0).max(0))
        .await?
        .into_iter()
        .map(|m| serde_json::from_value(m.body).map_err(|e| ApiError::Internal(e.into())))
        .collect::<ApiResult<Vec<_>>>()?;
    let mut conn = st.pool.acquire().await?;
    let mut commands = commands::pending(&mut conn, dev.id, 100)
        .await?
        .into_iter()
        .filter(|c| RECOVERY_COMMANDS.contains(&c.command_type.as_str()))
        .map(|c| serde_json::from_value(c.envelope).map_err(|e| ApiError::Internal(e.into())))
        .collect::<ApiResult<Vec<mdm_core::envelope::Envelope>>>()?;
    // As in a sync: signatures of the keys that replaced the ones these were signed with.
    mdm_db::envelope_signatures::attach(&mut *conn, dev.tenant_id, &mut commands).await?;
    // Given back before anything else asks for one.
    drop(conn);
    Ok(Json(SyncResponse {
        server_time: Utc::now(),
        key_manifests,
        group_manifests: vec![],
        // Not the device's groups: the held policy stays as it is.
        group_membership: None,
        policies: vec![],
        commands,
        cursor: String::new(),
        poll_interval_secs: crate::poll_secs(&st, dev.tenant_id).await?,
        // Comes with the first normal sync after the renewal.
        server_trust: None,
    }))
}

/// `POST /device/v1/recover/acks`: results for unenroll and wipe commands only.
pub async fn acks(
    State(st): State<AppState>,
    r: RecoveringDevice,
    Json(req): Json<AckRequest>,
) -> ApiResult<Json<AckResponse>> {
    let dev = r.device;
    if req.results.len() > 100 {
        return Err(ApiError::BadRequest(
            "at most 100 results per request".into(),
        ));
    }
    let mut tx = st.pool.begin().await?;
    let allowed: Vec<Uuid> = commands::pending(&mut tx, dev.id, 500)
        .await?
        .into_iter()
        .filter(|c| RECOVERY_COMMANDS.contains(&c.command_type.as_str()))
        .map(|c| c.id)
        .collect();
    let mut accepted = 0;
    for res in req
        .results
        .iter()
        .filter(|x| allowed.contains(&x.command_id) && x.status.is_final())
    {
        let detail = res
            .detail
            .as_deref()
            .map(|d| d.chars().take(2000).collect::<String>());
        if commands::record_result(
            &mut tx,
            dev.id,
            res.command_id,
            res.status.as_str(),
            detail.as_deref(),
            res.at.unwrap_or_else(Utc::now),
        )
        .await?
        {
            accepted += 1;
            audit::append(
                &mut tx,
                dev.tenant_id,
                &format!("device:{}", dev.id),
                "device.command_result",
                &format!("command:{}", res.command_id),
                json!({"status": res.status, "via": "recovery"}),
            )
            .await?;
            crate::sync::retire_if_final(&mut tx, &dev, res.command_id, res.status).await?;
        }
    }
    tx.commit().await?;
    Ok(Json(AckResponse { accepted }))
}

/// `GET /pki/ca/{ca_id}`: one CA's certificate (DER), public: the Authority Information Access
/// `caIssuers` address of the certificates it issued, so clients can complete a chain.
pub async fn ca_certificate(
    State(st): State<AppState>,
    Path(ca_id): Path<Uuid>,
) -> ApiResult<Response> {
    let (_, ca) = pki::any_tenant(&st.pool, ca_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let pem = ca.cert_pem.as_deref().ok_or(ApiError::NotFound)?;
    let der = mdm_pki::pem_to_der(pem).map_err(|e| ApiError::Internal(anyhow::anyhow!(e)))?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/pkix-cert"),
            (header::CACHE_CONTROL, "max-age=3600"),
        ],
        der,
    )
        .into_response())
}

/// `GET /pki/crl/{ca_id}`: the CRL of one issuing CA (DER), public like any CRL. Regenerated on
/// each request; valid for a day.
pub async fn crl(State(st): State<AppState>, Path(ca_id): Path<Uuid>) -> ApiResult<Response> {
    let ca = pki::any_tenant(&st.pool, ca_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let (Some(cert_pem), Some(kid), Some(wrapped)) =
        (&ca.1.cert_pem, &ca.1.key_kek_kid, &ca.1.key_wrapped)
    else {
        return Err(ApiError::NotFound);
    };
    let kek = st
        .kek
        .as_ref()
        .ok_or_else(|| ApiError::Unavailable("MDM_KEK is not set".into()))?;
    let key = kek
        .unwrap(kid, &format!("ca_key:{}:{}", ca.0, ca.1.role), wrapped)
        .map_err(|e| ApiError::Internal(anyhow::anyhow!(e)))?;
    let ca_der =
        mdm_pki::pem_to_der(cert_pem).map_err(|e| ApiError::Internal(anyhow::anyhow!(e)))?;
    let revoked: Vec<mdm_pki::Revoked> = pki::revoked_for_crl(&st.pool, ca_id)
        .await?
        .into_iter()
        .map(|(serial_hex, revoked_at)| mdm_pki::Revoked {
            serial_hex,
            revoked_at,
        })
        .collect();
    // Seconds since the epoch: grows with every CRL this CA publishes.
    let number = Utc::now().timestamp().max(1) as u64;
    let der = mdm_pki::crl(&ca_der, &key, &revoked, number, 24)
        .map_err(|e| ApiError::Internal(anyhow::anyhow!(e)))?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/pkix-crl"),
            (header::CACHE_CONTROL, "max-age=300"),
        ],
        der,
    )
        .into_response())
}
