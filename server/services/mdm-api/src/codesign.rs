// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Code signing of uploads (docs/design/code-signing.md; owner, 16 Dec 2026: "allow signing of
//! windows exe and msi using the ca root. Setup code signing certificates for such executables
//! that are not signed and sign it", and "also allow local timestamping").
//!
//! An EXE or MSI uploaded without an Authenticode signature is signed with the code-signing
//! certificate (issued by the code-signing CA under the MyDM root; `mdm_http::codesign`),
//! time-stamped by MyDM's own time-stamping authority or a public one, and stored as a new blob
//! that the suggested setting uses. The upload as it came stays in the store, linked to its
//! signed copy (`signed_content`), so uploading it again gives the same signed copy. Files that
//! are signed already are never touched.

use crate::rbac::actor;
use crate::AppState;
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use mdm_db::{apps, audit, codesign as db};
use mdm_http::codesign::{self as cs, NotReady};
use mdm_http::{ApiError, ApiResult};
use mdm_pki::{KeyFamily, SigningPurpose};
use serde::{Deserialize, Serialize};
use serde_json::json;

/// What happened to an upload's signature.
#[derive(Debug, Clone, Serialize)]
pub struct SignOutcome {
    /// `signed` (MyDM signed it now or earlier), `already_signed` (left as it came),
    /// `not_signed` (left unsigned: `reason` says why) or `not_applicable` (not an EXE or MSI).
    pub status: &'static str,
    /// The blob the catalog should use: the signed copy, or the upload itself.
    pub sha256: String,
    pub size: i64,
    /// The upload as it came, when a signed copy is used instead.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_sha256: Option<String>,
    /// `ecdsa` or `rsa`, the kind of signature, when signed here.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_family: Option<String>,
    /// The signer's subject (MyDM's code-signing certificate) when signed here.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
    /// `local`, `url` or `none`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl SignOutcome {
    /// Not an EXE or MSI: nothing to sign.
    pub fn not_applicable(blob: &apps::Blob) -> Self {
        Self::left("not_applicable", blob, None)
    }

    fn left(status: &'static str, blob: &apps::Blob, reason: Option<String>) -> Self {
        SignOutcome {
            status,
            sha256: blob.sha256.clone(),
            size: blob.size,
            source_sha256: None,
            key_family: None,
            signer: None,
            timestamp: None,
            reason,
        }
    }
}

pub(crate) fn publisher(values: &mdm_db::settings::Values) -> String {
    cs::publisher_name(values)
}

pub(crate) fn not_ready(e: NotReady) -> ApiError {
    match e {
        NotReady::NoCa | NotReady::NoCaLeft(..) | NotReady::NoKek => {
            ApiError::Unavailable(e.to_string())
        }
        NotReady::Other(e) => ApiError::Internal(e),
    }
}

/// A time stamp over `digest`: the configured source, falling back to MyDM's own authority (of the
/// signature's key family) when a public server fails. Returns the token and which source gave it.
async fn timestamp(
    st: &AppState,
    values: &mdm_db::settings::Values,
    family: KeyFamily,
    digest: [u8; 32],
) -> ApiResult<Option<(Vec<u8>, &'static str)>> {
    let mode = values.str("codesign.timestamp");
    if mode == "off" {
        return Ok(None);
    }
    if mode == "url" {
        let url = values.str("codesign.timestamp_url");
        if !url.trim().is_empty() {
            match remote_timestamp(values, url.trim(), &digest).await {
                Ok(t) => return Ok(Some((t, "url"))),
                Err(e) => {
                    tracing::warn!(error = %e, url, "time-stamping server failed, using MyDM's own")
                }
            }
        }
    }
    let kek = st.signer.as_ref().map(|s| &s.kek);
    let authority = cs::authority(&st.pool, kek, st.tenant_id, family, &publisher(values))
        .await
        .map_err(not_ready)?;
    let (req, nonce) = mdm_codesign::tsa::request(&digest);
    let resp = authority.respond(&req, chrono::Utc::now());
    let (token, _) = mdm_codesign::tsa::read_response(&resp, &digest, &nonce)
        .map_err(|e| ApiError::Internal(anyhow::anyhow!(e)))?;
    Ok(Some((token, "local")))
}

async fn remote_timestamp(
    values: &mdm_db::settings::Values,
    url: &str,
    digest: &[u8; 32],
) -> anyhow::Result<Vec<u8>> {
    let mut b = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .user_agent(concat!("mydm/", env!("CARGO_PKG_VERSION")));
    let proxy = values.str("network.proxy_url");
    if !proxy.trim().is_empty() {
        b = b.proxy(reqwest::Proxy::all(proxy.trim())?);
    }
    let (req, nonce) = mdm_codesign::tsa::request(digest);
    let resp = b
        .build()?
        .post(url)
        .header("content-type", "application/timestamp-query")
        .body(req)
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;
    let (token, _) = mdm_codesign::tsa::read_response(&resp, digest, &nonce)?;
    Ok(token)
}

/// Sign an uploaded blob when it is an unsigned EXE or MSI and signing is on. Never fails the
/// upload: anything that stops signing comes back as `not_signed` with the reason.
pub async fn sign_upload(
    st: &AppState,
    blob: &apps::Blob,
    program_name: Option<&str>,
) -> ApiResult<SignOutcome> {
    let values = crate::settings::values(st).await?;
    if !values.bool("codesign.sign_unsigned") {
        return Ok(SignOutcome::left(
            "not_signed",
            blob,
            Some("signing uploads is off (Settings, Code signing)".into()),
        ));
    }
    match sign_blob(st, &values, blob, program_name, false).await {
        Ok(o) => Ok(o),
        Err(ApiError::Unavailable(m)) => Ok(SignOutcome::left("not_signed", blob, Some(m))),
        Err(e) => Err(e),
    }
}

/// Sign a blob (see [`sign_upload`]); errors are the caller's. With `again`, a copy that carries the
/// other kind of signature is replaced by a new one.
pub(crate) async fn sign_blob(
    st: &AppState,
    values: &mdm_db::settings::Values,
    blob: &apps::Blob,
    program_name: Option<&str>,
    again: bool,
) -> ApiResult<SignOutcome> {
    let family = cs::family(&st.pool, st.tenant_id, values).await?;
    let store = crate::apps::store(st)?;
    let path = store.path(&blob.sha256).ok_or(ApiError::NotFound)?;
    // Signed before: the same copy again, unless its certificate was revoked or its kind of
    // signature is no longer trusted.
    if let Some(done) = db::signed_copy(&st.pool, st.tenant_id, &blob.sha256).await? {
        let cert = db::get(&st.pool, st.tenant_id, done.signing_cert_id).await?;
        let stopped = db::stopped(&st.pool, st.tenant_id).await?;
        let outdated = cert.as_ref().is_some_and(|c| {
            c.status == "revoked"
                || stopped.is_some_and(|s| s.key_family == c.key_family)
                || (again && c.key_family != family.as_str())
        });
        if !outdated && store.exists(&done.signed_sha256).await {
            let size =
                tokio::fs::metadata(store.path(&done.signed_sha256).ok_or(ApiError::NotFound)?)
                    .await
                    .map(|m| m.len() as i64)
                    .unwrap_or_default();
            return Ok(SignOutcome {
                status: "signed",
                sha256: done.signed_sha256,
                size,
                source_sha256: Some(blob.sha256.clone()),
                key_family: cert.as_ref().map(|c| c.key_family.clone()),
                signer: cert.map(|c| c.subject),
                timestamp: Some(done.timestamp_source),
                reason: None,
            });
        }
    }
    let p = path.clone();
    let state = tokio::task::spawn_blocking(move || match mdm_codesign::detect(&p) {
        Err(mdm_codesign::Error::UnknownFormat) => Ok(None),
        Err(e) => Err(e),
        Ok(_) => mdm_codesign::is_signed(&p).map(Some),
    })
    .await
    .map_err(|e| ApiError::Internal(e.into()))?;
    match state {
        Ok(None) => return Ok(SignOutcome::left("not_applicable", blob, None)),
        Ok(Some(true)) => return Ok(SignOutcome::left("already_signed", blob, None)),
        Ok(Some(false)) => {}
        Err(e) => {
            return Ok(SignOutcome::left(
                "not_signed",
                blob,
                Some(format!("can't be signed: {e}")),
            ))
        }
    }
    let kek = st.signer.as_ref().map(|s| &s.kek);
    let in_use = cs::in_use(
        &st.pool,
        kek,
        st.tenant_id,
        SigningPurpose::CodeSigning,
        family,
        &publisher(values),
        &actor(),
    )
    .await
    .map_err(not_ready)?;
    if in_use.issued {
        // A new publisher: devices learn it from their next Settings policy.
        if let Err(e) = crate::agent_settings::sync_all(st, &actor()).await {
            tracing::warn!("code-signing trust not published to the groups yet: {e}");
        }
    }
    let cert_id = in_use.cert.id;
    let subject = in_use.cert.subject.clone();
    let signer = in_use.signer;
    let opts = mdm_codesign::Options {
        program_name: program_name
            .map(|n| n.chars().take(100).collect())
            .or_else(|| blob.filename.clone()),
        more_info_url: None,
    };
    let p = path.clone();
    let prepared = tokio::task::spawn_blocking(move || mdm_codesign::prepare(&p, &signer, &opts))
        .await
        .map_err(|e| ApiError::Internal(e.into()))?;
    let prepared = match prepared {
        Ok(p) => p,
        Err(e @ (mdm_codesign::Error::Malformed(_) | mdm_codesign::Error::AlreadySigned)) => {
            return Ok(SignOutcome::left(
                "not_signed",
                blob,
                Some(format!("can't be signed: {e}")),
            ))
        }
        Err(e) => return Err(ApiError::Internal(anyhow::anyhow!(e))),
    };
    let stamp = timestamp(st, values, family, prepared.timestamp_digest()).await?;
    let source = stamp.as_ref().map(|(_, s)| *s).unwrap_or("none");
    let tmp = store.tmp_path().map_err(|e| ApiError::Internal(e.into()))?;
    let (input, out) = (path.clone(), tmp.clone());
    let outcome =
        tokio::task::spawn_blocking(move || prepared.write(&input, &out, stamp.map(|(t, _)| t)))
            .await
            .map_err(|e| ApiError::Internal(e.into()))?;
    let outcome = match outcome {
        Ok(o) => o,
        Err(e) => {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(ApiError::Internal(anyhow::anyhow!(e)));
        }
    };
    let max = values.int("content.max_upload_mb").max(1) as u64 * 1024 * 1024 + 64 * 1024 * 1024;
    let stored = store
        .adopt(&tmp, max)
        .await
        .map_err(crate::apps::content_err)?;
    let mut tx = st.pool.begin().await?;
    let signed_blob = apps::register_blob(
        &mut tx,
        st.tenant_id,
        &stored.sha256,
        stored.size as i64,
        &blob.media_type,
        blob.filename.as_deref(),
        &actor(),
    )
    .await?;
    db::record_signed(
        &mut tx,
        st.tenant_id,
        &blob.sha256,
        &stored.sha256,
        cert_id,
        &outcome.authenticode_sha256,
        source,
        outcome.timestamp.as_ref().map(|t| t.gen_time),
        &actor(),
    )
    .await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor(),
        "content.sign",
        &format!("content:{}", stored.sha256),
        json!({"source": blob.sha256, "format": outcome.format.as_str(),
            "signing_cert": cert_id, "key_family": family.as_str(), "timestamp": source, "filename": blob.filename}),
    )
    .await?;
    tx.commit().await?;
    Ok(SignOutcome {
        status: "signed",
        sha256: signed_blob.sha256,
        size: signed_blob.size,
        source_sha256: Some(blob.sha256.clone()),
        key_family: Some(family.as_str().into()),
        signer: Some(subject),
        timestamp: Some(source.to_string()),
        reason: None,
    })
}

/// `POST /api/v1/content/{sha256}/sign`: sign an EXE or MSI already in the content store (an
/// upload from before signing was set up). Answers the signed copy; the policies that use the
/// upload are not changed (point them at the new SHA-256, or upload again).
pub async fn sign_existing(
    State(st): State<AppState>,
    Path(sha256): Path<String>,
) -> ApiResult<Json<SignOutcome>> {
    if !mdm_content::is_sha256(&sha256) {
        return Err(ApiError::NotFound);
    }
    let blob = apps::blob(&st.pool, st.tenant_id, &sha256)
        .await?
        .ok_or(ApiError::NotFound)?;
    let values = crate::settings::values(&st).await?;
    let out = sign_blob(&st, &values, &blob, None, false).await?;
    match out.status {
        "signed" | "already_signed" => Ok(Json(out)),
        "not_applicable" => Err(ApiError::BadRequest(
            "only Windows programs (EXE) and installers (MSI) can be signed".into(),
        )),
        _ => Err(ApiError::BadRequest(
            out.reason.unwrap_or_else(|| "can't be signed".into()),
        )),
    }
}

/// A certificate in use, as the console shows it.
#[derive(Serialize)]
pub struct CertView {
    pub id: uuid::Uuid,
    pub purpose: String,
    /// `ecdsa` or `rsa`.
    pub key_family: String,
    pub subject: String,
    pub sha256: String,
    pub not_before: chrono::DateTime<chrono::Utc>,
    pub not_after: chrono::DateTime<chrono::Utc>,
    pub status: String,
    pub cert_pem: String,
}

impl From<db::SigningCert> for CertView {
    fn from(c: db::SigningCert) -> Self {
        CertView {
            id: c.id,
            purpose: c.purpose,
            key_family: c.key_family,
            subject: c.subject,
            sha256: c.sha256,
            not_before: c.not_before,
            not_after: c.not_after,
            status: c.status,
            cert_pem: c.cert_pem,
        }
    }
}

#[derive(Serialize)]
pub struct Status {
    /// Whether the code-signing CA new signatures come from is active (Certificate authorities, role
    /// `code_signing`).
    pub ca_ready: bool,
    pub ca_id: Option<uuid::Uuid>,
    /// The key family new signatures come from: `ecdsa` or `rsa`.
    pub signs_with: String,
    /// Both key families: their CA and whether Windows devices are to trust their signatures.
    pub sides: Vec<crate::codesign_sides::Side>,
    /// Every signing certificate, newest first (retired ones stay: what they signed stays valid).
    pub certificates: Vec<CertView>,
    /// How many uploads MyDM signed.
    pub signed_uploads: i64,
}

/// `GET /api/v1/code-signing`: the code-signing CAs and the certificates it issued.
pub async fn status(State(st): State<AppState>) -> ApiResult<Json<Status>> {
    let values = crate::settings::values(&st).await?;
    let family = cs::family(&st.pool, st.tenant_id, &values).await?;
    let sides = crate::codesign_sides::sides(&st).await?;
    let ca_id = sides
        .iter()
        .find(|s| s.key_family == family.as_str())
        .and_then(|s| s.ca_id);
    let certificates = db::list(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .map(CertView::from)
        .collect();
    let signed_uploads: i64 =
        sqlx::query_scalar("SELECT count(*) FROM signed_content WHERE tenant_id = $1")
            .bind(st.tenant_id)
            .fetch_one(&st.pool)
            .await?;
    Ok(Json(Status {
        ca_ready: ca_id.is_some(),
        ca_id,
        signs_with: family.as_str().into(),
        sides,
        certificates,
        signed_uploads,
    }))
}

#[derive(Deserialize)]
pub struct RenewIn {
    /// `code_signing` or `timestamping`.
    purpose: String,
    /// `ecdsa` or `rsa`; left out: the one new signatures come from.
    #[serde(default)]
    key_family: Option<String>,
    /// Revoke the old certificate (its key may have leaked): it goes on the code-signing CA's
    /// CRL, and Windows devices that check it stop trusting what it signed.
    #[serde(default)]
    revoke: bool,
}

/// `POST /api/v1/code-signing/renew`: issue a new certificate for a purpose now. Files signed with
/// the old one stay valid, unless it is revoked (`revoke`, for a key that may have leaked).
pub async fn renew(
    State(st): State<AppState>,
    Json(b): Json<RenewIn>,
) -> ApiResult<(StatusCode, Json<CertView>)> {
    let purpose = SigningPurpose::parse(&b.purpose).ok_or_else(|| {
        ApiError::BadRequest("purpose must be code_signing or timestamping".into())
    })?;
    let values = crate::settings::values(&st).await?;
    let family = match b.key_family.as_deref() {
        None => cs::family(&st.pool, st.tenant_id, &values).await?,
        Some(f) => KeyFamily::parse(f)
            .ok_or_else(|| ApiError::BadRequest("key_family must be ecdsa or rsa".into()))?,
    };
    let stopped = db::stopped(&st.pool, st.tenant_id).await?;
    if stopped.is_some_and(|s| s.key_family == family.as_str()) {
        return Err(ApiError::Conflict(
            "signatures of this kind are no longer trusted: trust them again first".into(),
        ));
    }
    mdm_db::pki::active_in(&st.pool, st.tenant_id, "code_signing", family.as_str())
        .await?
        .ok_or_else(|| not_ready(NotReady::NoCa))?;
    let mut tx = st.pool.begin().await?;
    db::lock(&mut tx, st.tenant_id, purpose.as_str()).await?;
    let fam = family.as_str();
    db::retire(&mut tx, st.tenant_id, purpose.as_str(), fam, b.revoke).await?;
    audit::append(
        &mut tx,
        st.tenant_id,
        &actor(),
        if b.revoke {
            "pki.signing_cert.revoke"
        } else {
            "pki.signing_cert.retire"
        },
        &format!("signing_cert:{}", purpose.as_str()),
        json!({"purpose": purpose.as_str(), "key_family": fam, "revoke": b.revoke}),
    )
    .await?;
    tx.commit().await?;
    let kek = st.signer.as_ref().map(|s| &s.kek);
    let in_use = cs::in_use(
        &st.pool,
        kek,
        st.tenant_id,
        purpose,
        family,
        &publisher(&values),
        &actor(),
    )
    .await
    .map_err(not_ready)?;
    // Devices trust the new code-signing certificate as a publisher from their next policy.
    if purpose == SigningPurpose::CodeSigning {
        crate::agent_settings::sync_all(&st, &actor()).await?;
    }
    Ok((StatusCode::CREATED, Json(in_use.cert.into())))
}

/// The setting type that makes Windows devices trust what MyDM signs.
pub const TRUST_SETTING_TYPE: &str = "windows.code_signing_trust@1";

/// Settings whose change alters what devices get.
pub fn delivered_key(key: &str) -> bool {
    matches!(key, "codesign.trust_on_devices" | "codesign.publisher")
}

/// Most certificates `windows.code_signing_trust@1` takes.
const TRUST_MAX: usize = 20;

/// The `windows.code_signing_trust@1` value for the groups' Settings policies: for each key family
/// that signed files and is still trusted, the roots in use (Trusted Root), the code-signing CAs
/// (Intermediate) and the code-signing certificates that signed files may carry (Trusted
/// Publishers: the active one and earlier ones not yet ended or revoked). `None` until a
/// code-signing certificate exists, or with `codesign.trust_on_devices` off.
pub async fn device_trust(
    st: &AppState,
    values: &mdm_db::settings::Values,
) -> ApiResult<Option<serde_json::Value>> {
    if !values.bool("codesign.trust_on_devices") {
        return Ok(None);
    }
    let now = chrono::Utc::now();
    let stopped = db::stopped(&st.pool, st.tenant_id).await?;
    let publishers: Vec<db::SigningCert> = db::list(&st.pool, st.tenant_id)
        .await?
        .into_iter()
        .filter(|c| c.purpose == "code_signing" && c.status != "revoked" && c.not_after > now)
        .filter(|c| {
            stopped
                .as_ref()
                .is_none_or(|s| s.key_family != c.key_family)
        })
        .collect();
    if publishers.is_empty() {
        return Ok(None);
    }
    // The newest five of each side; fewer when both sides together would be too many.
    for newest in (1..=5).rev() {
        let certs = trust_of(st, &publishers, newest).await?;
        if certs.len() <= TRUST_MAX || newest == 1 {
            return Ok(Some(json!({"certificates": certs})));
        }
    }
    Ok(None)
}

async fn trust_of(
    st: &AppState,
    publishers: &[db::SigningCert],
    newest: usize,
) -> ApiResult<Vec<serde_json::Value>> {
    let b64 = |pem: &str| -> ApiResult<String> {
        use base64::Engine;
        let der = mdm_pki::pem_to_der(pem).map_err(|e| ApiError::Internal(anyhow::anyhow!(e)))?;
        Ok(base64::engine::general_purpose::STANDARD.encode(der))
    };
    let (mut roots, mut cas, mut leaves) = (vec![], vec![], vec![]);
    for family in ["ecdsa", "rsa"] {
        let of: Vec<_> = publishers
            .iter()
            .filter(|p| p.key_family == family)
            .take(newest)
            .collect();
        if of.is_empty() {
            continue;
        }
        for r in mdm_db::pki::all_roots_in(&st.pool, st.tenant_id, family).await? {
            if !matches!(r.status.as_str(), "active" | "next" | "retiring") {
                continue;
            }
            if let Some(pem) = &r.cert_pem {
                let name = match roots.len() {
                    0 => "MyDM root".to_string(),
                    n => format!("MyDM root {}", n + 1),
                };
                roots.push(json!({"name": name, "x509": b64(pem)?, "store": "root"}));
            }
        }
        let mut seen = vec![];
        for p in of {
            if !seen.contains(&p.ca_id) {
                seen.push(p.ca_id);
                let ca = mdm_db::pki::get(&st.pool, st.tenant_id, p.ca_id).await?;
                if let Some(pem) = ca.and_then(|c| c.cert_pem) {
                    let name = format!("MyDM Code Signing CA {}", cas.len() + 1);
                    cas.push(json!({"name": name, "x509": b64(&pem)?, "store": "intermediate"}));
                }
            }
            let name = format!("MyDM publisher {}", leaves.len() + 1);
            leaves.push(
                json!({"name": name, "x509": b64(&p.cert_pem)?, "store": "trusted_publisher"}),
            );
        }
    }
    roots.extend(cas);
    roots.extend(leaves);
    Ok(roots)
}
