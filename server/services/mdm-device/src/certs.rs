// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Device identity certificates (PLAN.md, "Built-in certificate authority"; ARCHITECTURE.md §7.3):
//! issued at enrollment from the device's own CSR, renewed over the existing identity, and checked
//! when a device connects with a client certificate.

use crate::{AppState, AuthedDevice};
use axum::{extract::State, Json};
use chrono::Utc;
use mdm_core::api::{RenewRequest, RenewResponse};
use mdm_db::{audit, devices, pki};
use mdm_http::{ApiError, ApiResult};
use serde_json::json;
use sqlx::PgConnection;
use uuid::Uuid;

/// Device certificate lifetime (PLAN.md settings table default: 1 year).
pub const DEVICE_CERT_DAYS: i64 = 365;

pub use mdm_http::tls::PeerCertSha256;

/// CSR as PEM, or base64 / base64url DER.
pub fn csr_der(text: &str) -> Result<Vec<u8>, ApiError> {
    let body: String = text
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect::<String>()
        .replace(['\r', ' '], "");
    let norm = body
        .trim_end_matches('=')
        .replace('+', "-")
        .replace('/', "_");
    mdm_core::envelope::unb64(&norm)
        .ok_or_else(|| ApiError::BadRequest("`csr` is not PEM or base64".into()))
}

/// Issue a device certificate inside the caller's transaction. `Ok(None)` when no device identity
/// CA is active (the device keeps the interim bearer credential).
pub async fn issue(
    st: &AppState,
    conn: &mut PgConnection,
    tenant_id: Uuid,
    device_id: Uuid,
    csr_text: &str,
) -> ApiResult<Option<(Vec<String>, chrono::DateTime<Utc>)>> {
    let Some(ca) = pki::active(&mut *conn, tenant_id, "device_identity").await? else {
        return Ok(None);
    };
    // `devices.cert_days` (default DEVICE_CERT_DAYS).
    let cert_days = st
        .settings
        .get(&mut *conn, tenant_id)
        .await?
        .int("devices.cert_days");
    let kek = st
        .kek
        .as_ref()
        .ok_or_else(|| ApiError::Unavailable("MDM_KEK is not set".into()))?;
    let key = kek
        .unwrap(
            ca.key_kek_kid.as_deref().unwrap_or_default(),
            &format!("ca_key:{tenant_id}:device_identity"),
            ca.key_wrapped.as_deref().unwrap_or_default(),
        )
        .map_err(|e| ApiError::Internal(anyhow::anyhow!(e)))?;
    let ca_pem = ca.cert_pem.clone().unwrap_or_default();
    let ca_der =
        mdm_pki::pem_to_der(&ca_pem).map_err(|e| ApiError::Internal(anyhow::anyhow!(e)))?;
    let csr = csr_der(csr_text)?;
    let issued = mdm_pki::issue_device_cert(
        &ca_der,
        &key,
        &csr,
        &tenant_id.to_string(),
        &device_id.to_string(),
        cert_days,
        &mdm_pki::IssuerLinks::for_ca(mdm_http::tls::pki_base_url().as_deref(), &ca.id.to_string()),
    )
    .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    pki::record_issued(
        conn,
        tenant_id,
        ca.id,
        Some(device_id),
        &issued.sha256,
        &issued.serial_hex,
        &device_id.to_string(),
        issued.not_before,
        issued.not_after,
    )
    .await?;
    pki::set_device_fingerprint(conn, device_id, &issued.sha256).await?;
    audit::append(conn, tenant_id, &format!("device:{device_id}"), "device.certificate.issue", &format!("device:{device_id}"),
        json!({"sha256": issued.sha256, "serial": issued.serial_hex, "not_after": issued.not_after, "ca": ca.id})).await?;
    Ok(Some((
        vec![mdm_pki::der_to_pem(&issued.der), ca_pem],
        issued.not_after,
    )))
}

/// The trusted roots with their cross-signed certificates, for branch edges and remote staging
/// machines, which take a new root only through a root they hold (docs/design/root-ca-rotation.md).
pub async fn server_roots(st: &AppState, tenant_id: Uuid) -> ApiResult<serde_json::Value> {
    Ok(pki::all_roots(&st.pool, tenant_id)
        .await?
        .iter()
        .filter(|r| matches!(r.status.as_str(), "next" | "active" | "retiring"))
        .map(|r| {
            serde_json::json!({
                "certificate_pem": r.cert_pem,
                "cross_certificate_pem": r.cross_cert_pem,
            })
        })
        .collect())
}

/// Root CA certificates (PEM) for the enrollment response: every trusted one, the root new
/// enrollments pin first (contract §50.4).
pub async fn root_pems(st: &AppState, tenant_id: Uuid) -> ApiResult<Vec<String>> {
    let pin = mdm_http::tls::root_pin(&st.pool, tenant_id).await?;
    let mut roots = pki::all_roots(&st.pool, tenant_id).await?;
    roots.retain(|r| matches!(r.status.as_str(), "next" | "active" | "retiring"));
    roots.sort_by_key(|r| r.cert_sha256 != pin);
    Ok(roots.into_iter().filter_map(|r| r.cert_pem).collect())
}

/// Device by client-certificate fingerprint (live, not revoked, device not retired).
pub async fn device_by_cert(
    st: &AppState,
    sha: &str,
) -> ApiResult<Option<devices::DeviceIdentity>> {
    let Some(c) = pki::live_device_cert(&st.pool, sha).await? else {
        return Ok(None);
    };
    let Some(id) = c.device_id else {
        return Ok(None);
    };
    let d = devices::get(&st.pool, c.tenant_id, id).await?;
    Ok(d.map(|d| devices::DeviceIdentity {
        id: d.id,
        tenant_id: c.tenant_id,
        status: d.status,
    }))
}

/// `POST /device/v1/certificate/renew`: a new certificate for a new on-device key (ARCHITECTURE.md
/// §6.3: renewal at 70 % of the lifetime, new key pair every second renewal or on demand).
pub async fn renew(
    State(st): State<AppState>,
    AuthedDevice(dev): AuthedDevice,
    Json(req): Json<RenewRequest>,
) -> ApiResult<Json<RenewResponse>> {
    let mut tx = st.pool.begin().await?;
    let (chain, not_after) = issue(&st, &mut tx, dev.tenant_id, dev.id, &req.csr)
        .await?
        .ok_or_else(|| ApiError::Unavailable("no device identity CA is set up".into()))?;
    tx.commit().await?;
    Ok(Json(RenewResponse {
        certificate_chain: chain,
        not_after,
    }))
}
