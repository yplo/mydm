// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Network certificates (docs/contracts/v1.md §54): a phone whose policy has a company Wi-Fi with
//! EAP-TLS gets a certificate from the `network` CA for a key it made itself. The RADIUS server
//! trusts that CA; MyDM never does, so the certificate can't sign a device in here.

use crate::certs::csr_der;
use crate::user_signin::{merged_settings, require_cert_if_issued, PeerCert};
use crate::{AppState, AuthedDevice};
use axum::{extract::State, Json};
use mdm_core::network_access::{
    certificate_days, NetworkCertificateRequest, NetworkCertificateResponse,
    NetworkCertificateStatus,
};
use mdm_core::platform::DeviceStatus;
use mdm_db::{audit, devices, pki};
use mdm_http::{ApiError, ApiResult};
use serde_json::json;

const ROLE: &str = "network";
/// New certificates one device may get in a day: a phone asks about once a year.
const MAX_PER_DAY: i64 = 10;

/// Which CA issues now, and the certificate the server counts as the device's.
pub async fn status(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
) -> ApiResult<Json<NetworkCertificateStatus>> {
    let ca = pki::active(&st.pool, dev.tenant_id, ROLE).await?;
    Ok(Json(NetworkCertificateStatus {
        issuer_sha256: ca.and_then(|c| c.cert_sha256),
        certificate_sha256: pki::network_cert(&st.pool, dev.tenant_id, dev.id).await?,
    }))
}

/// A new network certificate for the key in the request; the one before it ends a few days later.
pub async fn issue(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    peer: PeerCert,
    Json(req): Json<NetworkCertificateRequest>,
) -> ApiResult<Json<NetworkCertificateResponse>> {
    require_cert_if_issued(&st, &dev, &peer).await?;
    let device = devices::get(&st.pool, dev.tenant_id, dev.id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let settings = merged_settings(&st, dev.tenant_id, &device).await?;
    let days = certificate_days(&settings, device.management_mode.as_deref()).ok_or(
        ApiError::Forbidden {
            code: "no_network",
            message: "this device's policy has no Wi-Fi network that signs in with a certificate",
        },
    )?;
    let ca = pki::active(&st.pool, dev.tenant_id, ROLE)
        .await?
        .ok_or_else(|| ApiError::Unavailable("no network CA is set up".into()))?;
    let kek = st
        .kek
        .as_ref()
        .ok_or_else(|| ApiError::Unavailable("MDM_KEK is not set".into()))?;
    let key = kek
        .unwrap(
            ca.key_kek_kid.as_deref().unwrap_or_default(),
            &format!("ca_key:{}:{ROLE}", dev.tenant_id),
            ca.key_wrapped.as_deref().unwrap_or_default(),
        )
        .map_err(|e| ApiError::Internal(anyhow::anyhow!(e)))?;
    let ca_pem = ca.cert_pem.clone().unwrap_or_default();
    let ca_der =
        mdm_pki::pem_to_der(&ca_pem).map_err(|e| ApiError::Internal(anyhow::anyhow!(e)))?;
    let issued = mdm_pki::issue_network_cert(
        &ca_der,
        &key,
        &csr_der(&req.csr)?,
        &dev.tenant_id.to_string(),
        &dev.id.to_string(),
        days,
        &mdm_pki::IssuerLinks::for_ca(mdm_http::tls::pki_base_url().as_deref(), &ca.id.to_string()),
    )
    .map_err(|e| ApiError::BadRequest(e.to_string()))?;

    let mut tx = st.pool.begin().await?;
    // Retiring the device, or a second request at the same moment, waits for this one.
    let state = pki::lock_device(&mut tx, dev.tenant_id, dev.id).await?;
    if state.as_deref() != Some(DeviceStatus::Active.as_str()) {
        return Err(ApiError::Forbidden {
            code: "device_not_active",
            message: "only an active device gets a network certificate",
        });
    }
    if pki::network_certs_today(&mut tx, dev.id).await? >= MAX_PER_DAY {
        return Err(ApiError::TooManyRequests(
            "too many network certificates for this device today".into(),
        ));
    }
    pki::record_network_cert(
        &mut tx,
        dev.tenant_id,
        ca.id,
        dev.id,
        &issued.sha256,
        &issued.serial_hex,
        issued.not_before,
        issued.not_after,
    )
    .await?;
    audit::append(
        &mut tx,
        dev.tenant_id,
        &format!("device:{}", dev.id),
        "device.network_certificate.issue",
        &format!("device:{}", dev.id),
        json!({"sha256": issued.sha256, "serial": issued.serial_hex, "not_after": issued.not_after, "ca": ca.id}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(NetworkCertificateResponse {
        certificate_chain: vec![mdm_pki::der_to_pem(&issued.der), ca_pem],
        sha256: issued.sha256,
        issuer_sha256: ca.cert_sha256.unwrap_or_default(),
        not_before: issued.not_before,
        not_after: issued.not_after,
    }))
}
