// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Built-in certificate authority (PLAN.md, "Built-in certificate authority").
//!
//! - **Root CA**: created and kept offline (`mdm-keytool ca-root-new`); it only signs intermediates.
//! - **Intermediates** (device identity, server TLS, network): the server generates the key
//!   (wrapped under the KEK by the caller), produces a CSR, the root signs it offline
//!   (`mdm-keytool ca-sign-intermediate`), and the signed certificate is uploaded.
//! - **Device identity certificates**: the device makes its key (Android Keystore, TPM) and sends a
//!   PKCS#10 CSR at enrollment; the device identity CA issues a 1-year certificate whose subject is
//!   the device ID. The CSR's subject is ignored: identity comes from the server, never the device.
//!
//! P-256 ECDSA throughout (supported by Android Keystore, TPM 2.0 and rustls). This is an interim
//! in-process library until the `mdm-pki` service owns the CA keys behind its own socket.

use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DistinguishedName,
    DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType, SerialNumber,
    PKCS_ECDSA_P256_SHA256,
};
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};

#[derive(Debug, thiserror::Error)]
pub enum PkiError {
    #[error("certificate generation failed: {0}")]
    Rcgen(#[from] rcgen::Error),
    #[error("invalid certificate: {0}")]
    Parse(String),
    #[error("{0}")]
    Rule(String),
}

/// Intermediate CA roles (PLAN.md hierarchy table).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaRole {
    DeviceIdentity,
    ServerTls,
    Network,
    /// Branch-site edges (docs/design/network-edge-and-staging-sites.md): their own issuer, so
    /// edges and devices never share one.
    Edge,
    /// Paired remote staging machines (same design, phase 2): their own issuer too.
    Staging,
}

impl CaRole {
    pub fn as_str(self) -> &'static str {
        match self {
            CaRole::DeviceIdentity => "device_identity",
            CaRole::ServerTls => "server_tls",
            CaRole::Network => "network",
            CaRole::Edge => "edge",
            CaRole::Staging => "staging",
        }
    }
    pub fn parse(s: &str) -> Option<CaRole> {
        [
            CaRole::DeviceIdentity,
            CaRole::ServerTls,
            CaRole::Network,
            CaRole::Edge,
            CaRole::Staging,
        ]
        .into_iter()
        .find(|r| r.as_str() == s)
    }
    fn common_name(self) -> &'static str {
        match self {
            CaRole::DeviceIdentity => "MyDM Device Identity CA",
            CaRole::ServerTls => "MyDM Server TLS CA",
            CaRole::Network => "MyDM Network CA",
            CaRole::Edge => "MyDM Edge CA",
            CaRole::Staging => "MyDM Staging CA",
        }
    }
}

/// SHA-256 (hex) of a DER certificate: the pin format (`MDM_CA_SHA256`, QR `ca_sha256`).
pub fn sha256_hex(der: &[u8]) -> String {
    hex::encode(Sha256::digest(der))
}

pub fn pem_to_der(pem: &str) -> Result<Vec<u8>, PkiError> {
    let (_, p) = x509_parser::pem::parse_x509_pem(pem.as_bytes())
        .map_err(|e| PkiError::Parse(e.to_string()))?;
    Ok(p.contents)
}

pub fn der_to_pem(der: &[u8]) -> String {
    pem_encode("CERTIFICATE", der)
}

/// A PKCS#8 private key as PEM.
pub fn key_to_pem(pkcs8_der: &[u8]) -> String {
    pem_encode("PRIVATE KEY", pkcs8_der)
}

fn pem_encode(label: &str, der: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::new();
    for ch in der.chunks(3) {
        let n = (ch[0] as u32) << 16
            | (*ch.get(1).unwrap_or(&0) as u32) << 8
            | *ch.get(2).unwrap_or(&0) as u32;
        b64.push(T[(n >> 18) as usize & 63] as char);
        b64.push(T[(n >> 12) as usize & 63] as char);
        b64.push(if ch.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        b64.push(if ch.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).expect("ascii"));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn random_serial() -> SerialNumber {
    let mut b = [0u8; 16];
    getrandom(&mut b);
    b[0] &= 0x7f; // positive
    SerialNumber::from_slice(&b)
}

fn getrandom(buf: &mut [u8]) {
    use rand::RngCore;
    rand::rngs::OsRng.fill_bytes(buf);
}

/// A new offline root CA (keytool only). Returns (certificate DER, private key PKCS#8 DER).
pub fn new_root(name: &str, years: i64) -> Result<(Vec<u8>, Vec<u8>), PkiError> {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let mut p = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, name);
    dn.push(DnType::OrganizationName, "MyDM");
    p.distinguished_name = dn;
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(1));
    p.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    p.not_before = OffsetDateTime::now_utc() - Duration::hours(1);
    p.not_after = OffsetDateTime::now_utc() + Duration::days(365 * years);
    p.serial_number = Some(random_serial());
    p.use_authority_key_identifier_extension = true;
    let cert = p.self_signed(&key)?;
    Ok((cert.der().to_vec(), key.serialize_der()))
}

/// A new intermediate key and its CSR (server side). Returns (key PKCS#8 DER to wrap, CSR DER).
pub fn new_intermediate_csr(role: CaRole, tenant: &str) -> Result<(Vec<u8>, Vec<u8>), PkiError> {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let mut p = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, role.common_name());
    dn.push(DnType::OrganizationName, "MyDM");
    dn.push(DnType::OrganizationalUnitName, format!("tenant {tenant}"));
    p.distinguished_name = dn;
    let csr = p.serialize_request(&key)?;
    Ok((key.serialize_der(), csr.der().to_vec()))
}

/// Sign an intermediate CSR with the root (keytool, offline). Path length 0: intermediates can't
/// make further CAs.
pub fn sign_intermediate(
    root_cert_der: &[u8],
    root_key_der: &[u8],
    csr_der: &[u8],
    years: i64,
) -> Result<Vec<u8>, PkiError> {
    let root_key = KeyPair::try_from(root_key_der)?;
    let issuer = Issuer::from_ca_cert_der(&root_cert_der.into(), root_key)?;
    let mut csr = CertificateSigningRequestParams::from_der(&csr_der.into())?;
    csr.params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    csr.params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    csr.params.extended_key_usages = vec![];
    csr.params.not_before = OffsetDateTime::now_utc() - Duration::hours(1);
    csr.params.not_after = OffsetDateTime::now_utc() + Duration::days(365 * years);
    csr.params.serial_number = Some(random_serial());
    csr.params.use_authority_key_identifier_extension = true;
    Ok(csr.signed_by(&issuer)?.der().to_vec())
}

/// Issued certificate details for the database.
#[derive(Debug, Clone)]
pub struct Issued {
    pub der: Vec<u8>,
    pub serial_hex: String,
    pub sha256: String,
    pub not_before: chrono::DateTime<chrono::Utc>,
    pub not_after: chrono::DateTime<chrono::Utc>,
}

fn to_chrono(t: OffsetDateTime) -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::from_timestamp(t.unix_timestamp(), 0).unwrap_or_default()
}

/// Issue a device identity certificate from a device's CSR. The CSR's own subject and extensions
/// are discarded; subject CN and URI SAN carry the server-assigned device ID.
pub fn issue_device_cert(
    ca_cert_der: &[u8],
    ca_key_der: &[u8],
    csr_der: &[u8],
    tenant_id: &str,
    device_id: &str,
    days: i64,
) -> Result<Issued, PkiError> {
    issue_client_cert(
        ca_cert_der,
        ca_key_der,
        csr_der,
        tenant_id,
        "device",
        device_id,
        None,
        days,
    )
}

/// Issue an edge certificate from an edge's CSR (the `edge` intermediate): subject CN and URI SAN
/// (`urn:mydm:edge:<tenant>:<edge>`) carry the server-assigned edge ID.
pub fn issue_edge_cert(
    ca_cert_der: &[u8],
    ca_key_der: &[u8],
    csr_der: &[u8],
    tenant_id: &str,
    edge_id: &str,
    days: i64,
) -> Result<Issued, PkiError> {
    issue_client_cert(
        ca_cert_der,
        ca_key_der,
        csr_der,
        tenant_id,
        "edge",
        edge_id,
        None,
        days,
    )
}

/// Issue a staging machine's certificate from its CSR (the `staging` intermediate): subject CN and
/// URI SAN (`urn:mydm:staging:<tenant>:<machine>`) carry the server-assigned machine ID.
pub fn issue_staging_cert(
    ca_cert_der: &[u8],
    ca_key_der: &[u8],
    csr_der: &[u8],
    tenant_id: &str,
    staging_id: &str,
    days: i64,
) -> Result<Issued, PkiError> {
    issue_client_cert(
        ca_cert_der,
        ca_key_der,
        csr_der,
        tenant_id,
        "staging",
        staging_id,
        None,
        days,
    )
}

/// Issue a device-user certificate (silent single sign-on, contract §41): the URI SAN
/// (`urn:mydm:device-user:…`) carries the server-assigned device and the person's MyDM ID; the
/// CSR's own subject is discarded. Never recorded in `issued_certs`, so it is no device identity.
pub fn issue_device_user_cert(
    ca_cert_der: &[u8],
    ca_key_der: &[u8],
    csr_der: &[u8],
    tenant_id: &str,
    device_id: &str,
    person_id: &str,
    days: i64,
) -> Result<Issued, PkiError> {
    issue_client_cert(
        ca_cert_der,
        ca_key_der,
        csr_der,
        tenant_id,
        "device-user",
        &format!("{device_id}:{person_id}"),
        Some("MyDM work apps"),
        days,
    )
}

/// The subject of a certificate, DER (what TLS servers name as acceptable issuers).
pub fn subject_der(cert_der: &[u8]) -> Result<Vec<u8>, PkiError> {
    use x509_parser::prelude::*;
    let (_, c) = X509Certificate::from_der(cert_der).map_err(|e| PkiError::Parse(e.to_string()))?;
    Ok(c.subject().as_raw().to_vec())
}

/// When a certificate ends.
pub fn not_after(cert_der: &[u8]) -> Result<chrono::DateTime<chrono::Utc>, PkiError> {
    use x509_parser::prelude::*;
    let (_, c) = X509Certificate::from_der(cert_der).map_err(|e| PkiError::Parse(e.to_string()))?;
    Ok(to_chrono(c.validity().not_after.to_datetime()))
}

#[allow(clippy::too_many_arguments)]
fn issue_client_cert(
    ca_cert_der: &[u8],
    ca_key_der: &[u8],
    csr_der: &[u8],
    tenant_id: &str,
    kind: &str,
    device_id: &str,
    // The subject's name when it isn't the ID (what a browser shows the person).
    name: Option<&str>,
    days: i64,
) -> Result<Issued, PkiError> {
    let ca_key = KeyPair::try_from(ca_key_der)?;
    let issuer = Issuer::from_ca_cert_der(&ca_cert_der.into(), ca_key)?;
    let mut csr = CertificateSigningRequestParams::from_der(&csr_der.into())
        .map_err(|e| PkiError::Rule(format!("not a valid PKCS#10 request: {e}")))?;
    let mut p = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, name.unwrap_or(device_id));
    dn.push(
        DnType::OrganizationalUnitName,
        format!("tenant {tenant_id}"),
    );
    p.distinguished_name = dn;
    p.subject_alt_names = vec![SanType::URI(
        format!("urn:mydm:{kind}:{tenant_id}:{device_id}").try_into()?,
    )];
    p.is_ca = IsCa::ExplicitNoCa;
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let now = OffsetDateTime::now_utc();
    p.not_before = now - Duration::hours(1);
    p.not_after = now + Duration::days(days);
    let serial = random_serial();
    p.serial_number = Some(serial.clone());
    p.use_authority_key_identifier_extension = true;
    csr.params = p;
    let cert = csr.signed_by(&issuer)?;
    let der = cert.der().to_vec();
    Ok(Issued {
        sha256: sha256_hex(&der),
        serial_hex: hex::encode(serial.as_ref()),
        not_before: to_chrono(now - Duration::hours(1)),
        not_after: to_chrono(now + Duration::days(days)),
        der,
    })
}

/// A revoked certificate for a CRL: serial (hex) and when it was revoked.
pub struct Revoked {
    pub serial_hex: String,
    pub revoked_at: chrono::DateTime<chrono::Utc>,
}

/// A CRL signed by the issuing CA (PLAN.md, Built-in certificate authority: "CRLs are published at
/// a URL on the MDM"). `number` must grow with every CRL of this CA; valid for `hours`.
pub fn crl(
    ca_cert_der: &[u8],
    ca_key_der: &[u8],
    revoked: &[Revoked],
    number: u64,
    hours: i64,
) -> Result<Vec<u8>, PkiError> {
    use rcgen::{CertificateRevocationListParams, KeyIdMethod, RevokedCertParams};
    let ca_key = KeyPair::try_from(ca_key_der)?;
    let issuer = Issuer::from_ca_cert_der(&ca_cert_der.into(), ca_key)?;
    let now = OffsetDateTime::now_utc();
    let mut revoked_certs = vec![];
    for r in revoked {
        let serial =
            hex::decode(&r.serial_hex).map_err(|e| PkiError::Rule(format!("bad serial: {e}")))?;
        revoked_certs.push(RevokedCertParams {
            serial_number: SerialNumber::from_slice(&serial),
            revocation_time: OffsetDateTime::from_unix_timestamp(r.revoked_at.timestamp())
                .unwrap_or(now),
            reason_code: None,
            invalidity_date: None,
        });
    }
    let params = CertificateRevocationListParams {
        this_update: now - Duration::minutes(5),
        next_update: now + Duration::hours(hours),
        crl_number: SerialNumber::from(number),
        issuing_distribution_point: None,
        revoked_certs,
        key_identifier_method: KeyIdMethod::Sha256,
    };
    Ok(params.signed_by(&issuer)?.der().to_vec())
}

/// Issue a server TLS certificate (names = DNS names or IP addresses) with a fresh key.
/// Returns (certificate DER, key PKCS#8 DER).
pub fn issue_server_cert(
    ca_cert_der: &[u8],
    ca_key_der: &[u8],
    names: &[String],
    days: i64,
) -> Result<(Vec<u8>, Vec<u8>), PkiError> {
    let ca_key = KeyPair::try_from(ca_key_der)?;
    let issuer = Issuer::from_ca_cert_der(&ca_cert_der.into(), ca_key)?;
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    // IP literals become IP SANs (rcgen would otherwise treat them as DNS names).
    let dns: Vec<String> = names
        .iter()
        .filter(|n| n.parse::<std::net::IpAddr>().is_err())
        .cloned()
        .collect();
    let mut p = CertificateParams::new(dns)?;
    for ip in names
        .iter()
        .filter_map(|n| n.parse::<std::net::IpAddr>().ok())
    {
        p.subject_alt_names.push(SanType::IpAddress(ip));
    }
    let mut dn = DistinguishedName::new();
    dn.push(
        DnType::CommonName,
        names.first().cloned().unwrap_or_else(|| "mdm".into()),
    );
    p.distinguished_name = dn;
    p.is_ca = IsCa::ExplicitNoCa;
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    p.not_before = OffsetDateTime::now_utc() - Duration::hours(1);
    p.not_after = OffsetDateTime::now_utc() + Duration::days(days);
    p.serial_number = Some(random_serial());
    p.use_authority_key_identifier_extension = true;
    let cert = p.signed_by(&key, &issuer)?;
    Ok((cert.der().to_vec(), key.serialize_der()))
}

/// Facts about a certificate the server needs (CA upload checks).
#[derive(Debug, Clone)]
pub struct CertInfo {
    pub subject: String,
    pub issuer: String,
    pub is_ca: bool,
    pub not_after: chrono::DateTime<chrono::Utc>,
    pub public_key_der: Vec<u8>,
}

pub fn inspect(der: &[u8]) -> Result<CertInfo, PkiError> {
    let (_, c) =
        x509_parser::parse_x509_certificate(der).map_err(|e| PkiError::Parse(e.to_string()))?;
    Ok(CertInfo {
        subject: c.subject().to_string(),
        issuer: c.issuer().to_string(),
        is_ca: c.is_ca(),
        not_after: chrono::DateTime::from_timestamp(c.validity().not_after.timestamp(), 0)
            .unwrap_or_default(),
        public_key_der: c.public_key().raw.to_vec(),
    })
}

/// Whether `child` was signed by `parent` (signature check, not a full path validation).
pub fn signed_by(child_der: &[u8], parent_der: &[u8]) -> bool {
    let (Ok((_, child)), Ok((_, parent))) = (
        x509_parser::parse_x509_certificate(child_der),
        x509_parser::parse_x509_certificate(parent_der),
    ) else {
        return false;
    };
    child.verify_signature(Some(parent.public_key())).is_ok()
}

/// SubjectPublicKeyInfo DER of a PKCS#8 key (to match an uploaded intermediate to its key).
pub fn public_key_of(key_der: &[u8]) -> Result<Vec<u8>, PkiError> {
    use rcgen::PublicKeyData;
    Ok(KeyPair::try_from(key_der)?.subject_public_key_info())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device_csr() -> Vec<u8> {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut p = CertificateParams::default();
        p.distinguished_name
            .push(DnType::CommonName, "attacker-chosen");
        p.serialize_request(&key).unwrap().der().to_vec()
    }

    #[test]
    fn root_intermediate_device_chain() {
        let (root, root_key) = new_root("Test Root", 15).unwrap();
        assert!(inspect(&root).unwrap().is_ca);
        let (int_key, csr) = new_intermediate_csr(CaRole::DeviceIdentity, "t1").unwrap();
        let int = sign_intermediate(&root, &root_key, &csr, 5).unwrap();
        assert!(signed_by(&int, &root));
        assert!(inspect(&int).unwrap().is_ca);
        assert_eq!(
            inspect(&int).unwrap().public_key_der,
            public_key_of(&int_key).unwrap()
        );

        let issued =
            issue_device_cert(&int, &int_key, &device_csr(), "t1", "dev-123", 365).unwrap();
        assert!(signed_by(&issued.der, &int));
        assert!(!signed_by(&issued.der, &root));
        let info = inspect(&issued.der).unwrap();
        assert!(info.subject.contains("dev-123"), "{}", info.subject);
        assert!(
            !info.subject.contains("attacker"),
            "CSR subject must be ignored"
        );
        assert!(!info.is_ca);
        assert_eq!(issued.sha256, sha256_hex(&issued.der));
        assert!(issued.not_after > chrono::Utc::now() + chrono::Duration::days(360));

        let (srv, _k) =
            issue_server_cert(&int, &int_key, &["mdm.lan".into(), "127.0.0.1".into()], 90).unwrap();
        assert!(signed_by(&srv, &int));
        let pem = der_to_pem(&root);
        assert_eq!(pem_to_der(&pem).unwrap(), root);
    }

    #[test]
    fn rejects_garbage_csr() {
        let (root, root_key) = new_root("Test Root", 1).unwrap();
        assert!(issue_device_cert(&root, &root_key, b"nope", "t", "d", 1).is_err());
    }
}
