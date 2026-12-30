// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The code-signing and time-stamping certificates in use (docs/design/code-signing.md), shared
//! by `mdm-api` (signing uploads) and `mdm-device` (the public time-stamping address). There is one
//! of each per key family with a code-signing CA (docs/design/rsa-code-signing.md).
//!
//! Both are issued by the tenant's active code-signing CA on first use and again when they come
//! within [`RENEW_BEFORE_DAYS`] of their end, when the CA was replaced, or when the publisher name
//! changed. Their keys are made on the server and kept wrapped under the KEK.

use mdm_db::codesign::{self as db, SigningCert};
use mdm_pki::{KeyFamily, SigningPurpose};
use uuid::Uuid;

/// Replace a signing certificate this long before it ends.
pub const RENEW_BEFORE_DAYS: i64 = 30;
/// Lifetime of a new code-signing certificate (capped at the CA's end). Signatures with a time
/// stamp stay valid after it ends, so nothing is signed again.
pub const CODE_SIGNING_DAYS: i64 = 730;
/// Lifetime of a new time-stamping certificate (capped at the CA's end).
pub const TIMESTAMPING_DAYS: i64 = 1825;

/// A certificate in use and what signs with it.
pub struct InUse {
    pub cert: SigningCert,
    pub signer: mdm_codesign::Signer,
    /// Issued by this call (devices must learn the new publisher).
    pub issued: bool,
}

/// The publisher name certificates carry: the code-signing setting, else the organization, else
/// "MyDM". The time-stamping certificate gets " Time Stamping" after it.
pub fn publisher_name(values: &mdm_db::settings::Values) -> String {
    let pick = |k: &str| values.str(k).trim().to_string();
    let name = [pick("codesign.publisher"), pick("branding.organization")]
        .into_iter()
        .find(|n| !n.is_empty())
        .unwrap_or_else(|| "MyDM".into());
    name.chars().take(48).collect()
}

fn subject_name(purpose: SigningPurpose, publisher: &str) -> String {
    match purpose {
        SigningPurpose::CodeSigning => publisher.to_string(),
        SigningPurpose::Timestamping => format!("{publisher} Time Stamping"),
    }
}

fn common_name(cert_pem: &str) -> Option<String> {
    let der = mdm_pki::pem_to_der(cert_pem).ok()?;
    let (_, c) = x509_parser::parse_x509_certificate(&der).ok()?;
    let cn = c
        .subject()
        .iter_common_name()
        .next()?
        .as_str()
        .ok()?
        .to_string();
    Some(cn)
}

/// Why there is no certificate to sign with.
#[derive(Debug, thiserror::Error)]
pub enum NotReady {
    #[error("the {0} code-signing CA is missing, and {1} signatures are no longer trusted: create the CA under Settings, Certificates (role code signing) and have the root sign it")]
    NoCaLeft(&'static str, &'static str),
    #[error("no code-signing CA yet: create it under Settings, Certificates (role code signing) and have the root sign it")]
    NoCa,
    #[error("the server has no key-encryption key (MDM_KEK)")]
    NoKek,
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

impl From<sqlx::Error> for NotReady {
    fn from(e: sqlx::Error) -> Self {
        NotReady::Other(e.into())
    }
}

/// The key family new signatures come from: RSA once its code-signing CA is in use, unless the
/// setting says ECDSA; never the side that is no longer trusted (docs/design/rsa-code-signing.md).
pub async fn family(
    pool: &sqlx::PgPool,
    tenant_id: Uuid,
    values: &mdm_db::settings::Values,
) -> sqlx::Result<KeyFamily> {
    if let Some(s) = db::stopped(pool, tenant_id).await? {
        return Ok(match s.key_family.as_str() {
            "ecdsa" => KeyFamily::Rsa,
            _ => KeyFamily::Ecdsa,
        });
    }
    if values.str("codesign.key_family") == "ecdsa" {
        return Ok(KeyFamily::Ecdsa);
    }
    let rsa = mdm_db::pki::active_in(pool, tenant_id, "code_signing", "rsa").await?;
    Ok(match rsa {
        Some(_) => KeyFamily::Rsa,
        None => KeyFamily::Ecdsa,
    })
}

/// The certificate for `purpose` from the CA of `family`, issued first if needed.
#[allow(clippy::too_many_arguments)]
pub async fn in_use(
    pool: &sqlx::PgPool,
    kek: Option<&mdm_signer::Kek>,
    tenant_id: Uuid,
    purpose: SigningPurpose,
    family: KeyFamily,
    publisher: &str,
    actor: &str,
) -> Result<InUse, NotReady> {
    let kek = kek.ok_or(NotReady::NoKek)?;
    let fam = family.as_str();
    let ca = match mdm_db::pki::active_in(pool, tenant_id, "code_signing", fam).await? {
        Some(ca) => ca,
        None => {
            return Err(match (family, db::stopped(pool, tenant_id).await?) {
                (KeyFamily::Rsa, Some(_)) => NotReady::NoCaLeft("RSA", "ECDSA"),
                (KeyFamily::Ecdsa, Some(_)) => NotReady::NoCaLeft("ECDSA", "RSA"),
                _ => NotReady::NoCa,
            })
        }
    };
    let ca_der = mdm_pki::pem_to_der(ca.cert_pem.as_deref().unwrap_or_default())
        .map_err(|e| anyhow::anyhow!(e))?;
    let name = subject_name(purpose, publisher);
    let fresh = |c: &SigningCert| {
        c.ca_id == ca.id
            && c.not_after > chrono::Utc::now() + chrono::Duration::days(RENEW_BEFORE_DAYS)
            && common_name(&c.cert_pem).as_deref() == Some(name.as_str())
    };
    let mut issued = false;
    let cert = match db::active(pool, tenant_id, purpose.as_str(), fam).await? {
        Some(c) if fresh(&c) => c,
        _ => {
            // An RSA key takes seconds: off the request threads, before anything is locked.
            let key = tokio::task::spawn_blocking(move || mdm_pki::new_signing_key(family))
                .await
                .map_err(|e| anyhow::anyhow!(e))?
                .map_err(|e| anyhow::anyhow!(e))?;
            let mut tx = pool.begin().await?;
            db::lock(&mut tx, tenant_id, purpose.as_str()).await?;
            let c = match db::active_in(&mut tx, tenant_id, purpose.as_str(), fam).await? {
                Some(c) if fresh(&c) => c, // issued meanwhile by another request
                _ => {
                    issued = true;
                    issue(
                        &mut tx, kek, tenant_id, &ca, &ca_der, &key, purpose, &name, actor,
                    )
                    .await?
                }
            };
            tx.commit().await?;
            c
        }
    };
    let key = kek
        .unwrap(
            &cert.key_kek_kid,
            &db::key_aad(tenant_id, cert.id),
            &cert.key_wrapped,
        )
        .map_err(|e| anyhow::anyhow!(e))?;
    let cert_der = mdm_pki::pem_to_der(&cert.cert_pem).map_err(|e| anyhow::anyhow!(e))?;
    let signer =
        mdm_codesign::Signer::new(cert_der, vec![ca_der], &key).map_err(|e| anyhow::anyhow!(e))?;
    Ok(InUse {
        cert,
        signer,
        issued,
    })
}

/// Issue a new certificate for `purpose` and make it the active one (in the caller's locked
/// transaction).
#[allow(clippy::too_many_arguments)]
async fn issue(
    tx: &mut sqlx::PgConnection,
    kek: &mdm_signer::Kek,
    tenant_id: Uuid,
    ca: &mdm_db::pki::Ca,
    ca_der: &[u8],
    key: &mdm_pki::KeyPair,
    purpose: SigningPurpose,
    name: &str,
    actor: &str,
) -> Result<SigningCert, NotReady> {
    let ca_key = kek
        .unwrap(
            ca.key_kek_kid.as_deref().unwrap_or_default(),
            &format!("ca_key:{tenant_id}:code_signing"),
            ca.key_wrapped.as_deref().unwrap_or_default(),
        )
        .map_err(|e| anyhow::anyhow!(e))?;
    let links =
        mdm_pki::IssuerLinks::for_ca(crate::tls::pki_base_url().as_deref(), &ca.id.to_string());
    let days = match purpose {
        SigningPurpose::CodeSigning => CODE_SIGNING_DAYS,
        SigningPurpose::Timestamping => TIMESTAMPING_DAYS,
    };
    let (issued, key) =
        mdm_pki::issue_signing_cert(ca_der, &ca_key, key, purpose, name, days, &links)
            .map_err(|e| anyhow::anyhow!(e))?;
    let id = Uuid::now_v7();
    let (kid, wrapped) = kek.wrap(&db::key_aad(tenant_id, id), &key);
    let subject = mdm_pki::inspect(&issued.der)
        .map(|i| i.subject)
        .unwrap_or_default();
    let c = db::insert_active(
        &mut *tx,
        tenant_id,
        id,
        purpose.as_str(),
        &ca.key_family,
        ca.id,
        &mdm_pki::der_to_pem(&issued.der),
        &issued.sha256,
        &issued.serial_hex,
        &subject,
        &kid,
        &wrapped,
        issued.not_before,
        issued.not_after,
        actor,
    )
    .await?;
    mdm_db::audit::append(
        &mut *tx,
        tenant_id,
        actor,
        "pki.signing_cert.issue",
        &format!("signing_cert:{id}"),
        serde_json::json!({"purpose": purpose.as_str(), "key_family": ca.key_family, "subject": subject,
            "sha256": issued.sha256, "not_after": issued.not_after}),
    )
    .await?;
    Ok(c)
}

/// The local time-stamping authority of `family`: the same side as the signature it stamps, so that
/// one doesn't fall with the other.
pub async fn authority(
    pool: &sqlx::PgPool,
    kek: Option<&mdm_signer::Kek>,
    tenant_id: Uuid,
    family: KeyFamily,
    publisher: &str,
) -> Result<mdm_codesign::tsa::Authority, NotReady> {
    let tsa = in_use(
        pool,
        kek,
        tenant_id,
        SigningPurpose::Timestamping,
        family,
        publisher,
        "system",
    )
    .await?;
    Ok(mdm_codesign::tsa::Authority {
        signer: tsa.signer,
        policy: mdm_codesign::oids::MYDM_TSA_POLICY.into(),
    })
}
