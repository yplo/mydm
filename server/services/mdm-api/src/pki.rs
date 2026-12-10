// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! PKI administration (PLAN.md, "Built-in certificate authority"): register the offline root,
//! create intermediates (key wrapped under the KEK, CSR signed offline by the root), list the CAs.

use crate::rbac::actor;
use crate::AppState;
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use mdm_db::{audit, pki};
use mdm_http::{ApiError, ApiResult};
use mdm_pki::CaRole;
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

fn bad(e: impl std::fmt::Display) -> ApiError {
    ApiError::BadRequest(e.to_string())
}

#[derive(Serialize)]
pub struct PkiOverview {
    authorities: Vec<pki::Ca>,
    live_issued_certificates: i64,
}

pub async fn overview(State(st): State<AppState>) -> ApiResult<Json<PkiOverview>> {
    let cas = pki::list(&st.pool, st.tenant_id).await?;
    let issued = pki::issued_count(&st.pool, st.tenant_id).await?;
    Ok(Json(PkiOverview {
        authorities: cas,
        live_issued_certificates: issued,
    }))
}

#[derive(Deserialize)]
pub struct RootIn {
    certificate_pem: String,
}

/// Register the public half of an offline root (`mdm-keytool ca-root-new`). Its SHA-256 is the pin
/// devices check at first contact (`MDM_CA_SHA256`, QR `ca_sha256`).
pub async fn add_root(
    State(st): State<AppState>,
    Json(b): Json<RootIn>,
) -> ApiResult<(StatusCode, Json<pki::Ca>)> {
    let der = mdm_pki::pem_to_der(&b.certificate_pem).map_err(bad)?;
    let info = mdm_pki::inspect(&der).map_err(bad)?;
    if !info.is_ca || info.subject != info.issuer || !mdm_pki::signed_by(&der, &der) {
        return Err(ApiError::BadRequest(
            "a root must be a self-signed CA certificate".into(),
        ));
    }
    let sha = mdm_pki::sha256_hex(&der);
    let mut tx = st.pool.begin().await?;
    let ca = pki::insert_root(
        &mut tx,
        st.tenant_id,
        &mdm_pki::der_to_pem(&der),
        &sha,
        info.not_after,
        &actor(),
    )
    .await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor(),
        "pki.root.register",
        &format!("ca:{}", ca.id),
        json!({"sha256": sha, "subject": info.subject}),
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(ca)))
}

#[derive(Deserialize)]
pub struct IntermediateIn {
    role: String,
}

/// Start an intermediate: the key is made here and wrapped under the KEK; the CSR goes to the
/// offline root (`mdm-keytool ca-sign-intermediate`).
pub async fn new_intermediate(
    State(st): State<AppState>,
    Json(b): Json<IntermediateIn>,
) -> ApiResult<(StatusCode, Json<pki::Ca>)> {
    let role = CaRole::parse(&b.role)
        .ok_or_else(|| bad("`role` must be device_identity, server_tls or network"))?;
    let kek = &st
        .signer
        .as_ref()
        .ok_or_else(|| ApiError::Unavailable("MDM_KEK is not set".into()))?
        .kek;
    let (key, csr) = mdm_pki::new_intermediate_csr(role, &st.tenant_id.to_string())
        .map_err(|e| ApiError::Internal(anyhow::anyhow!(e)))?;
    let (kek_kid, wrapped) = kek.wrap(&format!("ca_key:{}:{}", st.tenant_id, role.as_str()), &key);
    let csr_pem = pem("CERTIFICATE REQUEST", &csr);
    let mut tx = st.pool.begin().await?;
    let ca = pki::insert_pending(
        &mut tx,
        st.tenant_id,
        role.as_str(),
        &csr_pem,
        &kek_kid,
        &wrapped,
        &actor(),
    )
    .await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor(),
        "pki.intermediate.create",
        &format!("ca:{}", ca.id),
        json!({"role": role.as_str()}),
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(ca)))
}

fn pem(label: &str, der: &[u8]) -> String {
    mdm_pki::der_to_pem(der).replace("CERTIFICATE", label)
}

#[derive(Deserialize)]
pub struct CertIn {
    certificate_pem: String,
}

/// Upload the root-signed certificate for a pending intermediate and make it active.
pub async fn upload_intermediate(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<CertIn>,
) -> ApiResult<Json<pki::Ca>> {
    let ca = pki::get(&st.pool, st.tenant_id, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if ca.status != "pending" {
        return Err(ApiError::Conflict(
            "this intermediate is not waiting for a certificate".into(),
        ));
    }
    let der = mdm_pki::pem_to_der(&b.certificate_pem).map_err(bad)?;
    let info = mdm_pki::inspect(&der).map_err(bad)?;
    if !info.is_ca {
        return Err(bad("the certificate is not a CA certificate"));
    }
    // It must be signed by a registered root and carry the key we generated.
    let roots = pki::roots(&st.pool, st.tenant_id).await?;
    let signed = roots
        .iter()
        .filter_map(|r| r.cert_pem.as_deref())
        .filter_map(|p| mdm_pki::pem_to_der(p).ok())
        .any(|r| mdm_pki::signed_by(&der, &r));
    if !signed {
        return Err(bad("the certificate is not signed by a registered root"));
    }
    let kek = &st
        .signer
        .as_ref()
        .ok_or_else(|| ApiError::Unavailable("MDM_KEK is not set".into()))?
        .kek;
    let key = kek
        .unwrap(
            ca.key_kek_kid.as_deref().unwrap_or_default(),
            &format!("ca_key:{}:{}", st.tenant_id, ca.role),
            ca.key_wrapped.as_deref().unwrap_or_default(),
        )
        .map_err(|e| ApiError::Internal(anyhow::anyhow!(e)))?;
    if mdm_pki::public_key_of(&key).map_err(|e| ApiError::Internal(anyhow::anyhow!(e)))?
        != info.public_key_der
    {
        return Err(bad(
            "the certificate does not match this intermediate's key",
        ));
    }
    let sha = mdm_pki::sha256_hex(&der);
    let mut tx = st.pool.begin().await?;
    let ca = pki::activate(
        &mut tx,
        st.tenant_id,
        id,
        &mdm_pki::der_to_pem(&der),
        &sha,
        info.not_after,
    )
    .await?
    .ok_or(ApiError::NotFound)?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor(),
        "pki.intermediate.activate",
        &format!("ca:{id}"),
        json!({"role": ca.role, "sha256": sha}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(ca))
}
