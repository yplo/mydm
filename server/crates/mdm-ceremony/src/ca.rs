// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The offline root CA and the signing of intermediate CAs, as `mydmctl keytool ca-root-new` and
//! `ca-sign-intermediate` do them (`mdm_pki::new_root`, `mdm_pki::sign_intermediate`), but with a
//! pure-Rust P-256 key (`p256`), so the browser needs no C code. The certificates carry the same
//! extensions (tests compare them with `mdm-pki`'s), and the key file is `keytool`'s `RootCaFile`.
//!
//! The certificate request is checked here, not by rcgen (its check needs `ring`): an ECDSA P-256
//! request signed by its own key, whose subject has only the names an intermediate request from
//! `mdm_pki::new_intermediate_csr` carries. Only that subject and key reach the certificate; every
//! extension comes from here.

use anyhow::{bail, Context, Result};
use p256::ecdsa::{signature::Signer, signature::Verifier, DerSignature, SigningKey, VerifyingKey};
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyUsagePurpose,
    PublicKeyData, SerialNumber, SignatureAlgorithm, PKCS_ECDSA_P256_SHA256,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};

/// The root CA file as `keytool ca-root-new` writes it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RootCaFile {
    pub certificate_pem: String,
    /// SHA-256 of the certificate: the pin devices check.
    pub sha256: String,
    /// PKCS#8 private key, base64url. Secret.
    pub key: String,
}

impl RootCaFile {
    /// The public half as `POST /api/v1/pki/roots` takes it.
    pub fn public(&self) -> serde_json::Value {
        serde_json::json!({"certificate_pem": self.certificate_pem})
    }
}

/// A P-256 key for rcgen.
struct P256 {
    sk: SigningKey,
    point: Vec<u8>,
}

impl P256 {
    fn new(sk: SigningKey) -> Self {
        let point = sk
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec();
        Self { sk, point }
    }
}

impl PublicKeyData for P256 {
    fn der_bytes(&self) -> &[u8] {
        &self.point
    }
    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_ECDSA_P256_SHA256
    }
}

impl rcgen::SigningKey for P256 {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        let sig: DerSignature = self.sk.sign(msg);
        Ok(sig.as_bytes().to_vec())
    }
}

/// The public key of a checked request.
struct Point(Vec<u8>);

impl PublicKeyData for Point {
    fn der_bytes(&self) -> &[u8] {
        &self.0
    }
    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_ECDSA_P256_SHA256
    }
}

fn serial() -> SerialNumber {
    use rand::RngCore;
    let mut b = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut b);
    b[0] &= 0x7f; // positive
    SerialNumber::from_slice(&b)
}

fn pem(label: &str, der: &[u8]) -> String {
    use base64_lines::encode;
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in encode(der) {
        out.push_str(&line);
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// Standard base64 in 64-character lines (PEM).
mod base64_lines {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    pub fn encode(b: &[u8]) -> Vec<String> {
        let mut s = String::new();
        for c in b.chunks(3) {
            let n = (c[0] as u32) << 16
                | (*c.get(1).unwrap_or(&0) as u32) << 8
                | *c.get(2).unwrap_or(&0) as u32;
            for i in 0..4 {
                if i <= c.len() {
                    s.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
                } else {
                    s.push('=');
                }
            }
        }
        s.as_bytes()
            .chunks(64)
            .map(|l| String::from_utf8_lossy(l).into_owned())
            .collect()
    }

    pub fn decode(s: &str) -> Option<Vec<u8>> {
        let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        crate::unb64(&clean.replace('+', "-").replace('/', "_"))
    }
}

/// DER inside the first PEM block of any label.
pub fn pem_to_der(text: &str) -> Result<Vec<u8>> {
    let body: String = text
        .lines()
        .skip_while(|l| !l.starts_with("-----BEGIN"))
        .skip(1)
        .take_while(|l| !l.starts_with("-----END"))
        .collect();
    base64_lines::decode(&body).context("not PEM")
}

fn sha256_hex(der: &[u8]) -> String {
    hex::encode(Sha256::digest(der))
}

/// A new root CA, as `keytool ca-root-new --name <name> --years <years>`.
pub fn new_root(name: &str, years: i64) -> Result<RootCaFile> {
    let sk = SigningKey::random(&mut rand::rngs::OsRng);
    let key = P256::new(sk);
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
    p.serial_number = Some(serial());
    p.use_authority_key_identifier_extension = true;
    let cert = p.self_signed(&key)?;
    let pkcs8 = key.sk.to_pkcs8_der().context("encoding the key")?;
    Ok(RootCaFile {
        certificate_pem: pem("CERTIFICATE", cert.der()),
        sha256: sha256_hex(cert.der()),
        key: crate::b64(pkcs8.as_bytes()),
    })
}

/// Checks a certificate request and returns its subject and public key.
fn check_request(csr_der: &[u8]) -> Result<(DistinguishedName, Vec<u8>)> {
    use x509_parser::prelude::FromDer;
    let (_, csr) = x509_parser::certification_request::X509CertificationRequest::from_der(csr_der)
        .map_err(|_| anyhow::anyhow!("not a certificate request"))?;
    if csr.signature_algorithm.algorithm != x509_parser::oid_registry::OID_SIG_ECDSA_WITH_SHA256 {
        bail!("the request must be signed with ECDSA and SHA-256");
    }
    let info = &csr.certification_request_info;
    let spki = &info.subject_pki;
    if spki.algorithm.algorithm != x509_parser::oid_registry::OID_KEY_TYPE_EC_PUBLIC_KEY
        || spki
            .algorithm
            .parameters
            .as_ref()
            .and_then(|p| p.as_oid().ok())
            != Some(x509_parser::oid_registry::OID_EC_P256)
    {
        bail!("the request's key must be ECDSA P-256");
    }
    let point = spki.subject_public_key.data.to_vec();
    let vk =
        VerifyingKey::from_sec1_bytes(&point).context("the request's key is not a P-256 point")?;
    let sig = p256::ecdsa::Signature::from_der(&csr.signature_value.data)
        .context("the request's signature is not DER")?;
    vk.verify(info.raw, &sig)
        .map_err(|_| anyhow::anyhow!("the request's signature doesn't match its key"))?;
    Ok((names(&info.subject, "the request")?, point))
}

/// A subject as rcgen names, with only the kinds MyDM's certificates use.
fn names(subject: &x509_parser::x509::X509Name<'_>, what: &str) -> Result<DistinguishedName> {
    let mut dn = DistinguishedName::new();
    for rdn in subject.iter() {
        for a in rdn.iter() {
            let v = a
                .as_str()
                .map_err(|_| anyhow::anyhow!("a name in {what} is not text"))?;
            let ty = match a.attr_type() {
                o if *o == x509_parser::oid_registry::OID_X509_COMMON_NAME => DnType::CommonName,
                o if *o == x509_parser::oid_registry::OID_X509_ORGANIZATION_NAME => {
                    DnType::OrganizationName
                }
                o if *o == x509_parser::oid_registry::OID_X509_ORGANIZATIONAL_UNIT => {
                    DnType::OrganizationalUnitName
                }
                o => bail!("{what} has an unexpected name in its subject ({o})"),
            };
            dn.push(ty, v);
        }
    }
    Ok(dn)
}

/// Signs an intermediate request with the root, as `keytool ca-sign-intermediate --years
/// <years>`: path length 0, so an intermediate can't make further CAs.
pub fn sign_intermediate(root: &RootCaFile, csr_pem: &str, years: i64) -> Result<String> {
    let root_der = pem_to_der(&root.certificate_pem)?;
    if sha256_hex(&root_der) != root.sha256 {
        bail!("the root CA file is inconsistent");
    }
    let pkcs8 = crate::unb64(&root.key).context("bad key in the root CA file")?;
    let sk = SigningKey::from_pkcs8_der(&pkcs8).context("bad key in the root CA file")?;
    let key = P256::new(sk);
    // The issuer from the root's own certificate: its subject and key identifier (rcgen's reader
    // of certificates needs `ring`, so x509-parser reads it here).
    let (_, root_cert) = x509_parser::parse_x509_certificate(&root_der)
        .map_err(|_| anyhow::anyhow!("the root CA file's certificate can't be read"))?;
    let ski = root_cert
        .extensions()
        .iter()
        .find_map(|e| match e.parsed_extension() {
            x509_parser::extensions::ParsedExtension::SubjectKeyIdentifier(k) => Some(k.0.to_vec()),
            _ => None,
        })
        .context("the root CA certificate has no key identifier")?;
    let mut ip = CertificateParams::default();
    ip.distinguished_name = names(root_cert.subject(), "the root CA certificate")?;
    ip.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    ip.key_identifier_method = rcgen::KeyIdMethod::PreSpecified(ski);
    let root_subject = root_cert.subject().as_raw().to_vec();
    let issuer = Issuer::new(ip, key);
    let (dn, point) = check_request(&pem_to_der(csr_pem)?)?;
    let mut p = CertificateParams::default();
    p.distinguished_name = dn;
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    p.not_before = OffsetDateTime::now_utc() - Duration::hours(1);
    p.not_after = OffsetDateTime::now_utc() + Duration::days(365 * years);
    p.serial_number = Some(serial());
    p.use_authority_key_identifier_extension = true;
    let cert = p.signed_by(&Point(point), &issuer)?;
    // The issuer name must be the root's subject byte for byte, or chains won't build.
    let (_, made) = x509_parser::parse_x509_certificate(cert.der())
        .map_err(|_| anyhow::anyhow!("the new certificate can't be read"))?;
    if made.issuer().as_raw() != root_subject.as_slice() {
        bail!("the root CA's name can't be copied exactly");
    }
    Ok(pem("CERTIFICATE", cert.der()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_matches_mdm_pki_and_its_key_loads_there() {
        let root = new_root("Example Root CA", 20).unwrap();
        let der = pem_to_der(&root.certificate_pem).unwrap();
        assert_eq!(mdm_pki::sha256_hex(&der), root.sha256);
        assert_eq!(mdm_pki::der_to_pem(&der), root.certificate_pem);
        let info = mdm_pki::inspect(&der).unwrap();
        assert!(info.is_ca);
        assert_eq!(info.subject, info.issuer);
        assert!(mdm_pki::signed_by(&der, &der));
        let (ring_der, _) = mdm_pki::new_root("Example Root CA", 20).unwrap();
        let theirs = mdm_pki::inspect(&ring_der).unwrap();
        assert_eq!(info.subject, theirs.subject);
        // keytool (ring) signs with a key the browser made.
        let key = crate::unb64(&root.key).unwrap();
        let (_, csr) = mdm_pki::new_intermediate_csr(mdm_pki::CaRole::ServerTls, "t").unwrap();
        let by_ring = mdm_pki::sign_intermediate(&der, &key, &csr, 5).unwrap();
        assert!(mdm_pki::signed_by(&by_ring, &der));
    }

    #[test]
    fn intermediates_from_server_requests() {
        let root = new_root("Example Root CA", 20).unwrap();
        let root_der = pem_to_der(&root.certificate_pem).unwrap();
        let (_, csr) =
            mdm_pki::new_intermediate_csr(mdm_pki::CaRole::DeviceIdentity, "tenant-1").unwrap();
        let csr_pem = pem("CERTIFICATE REQUEST", &csr);
        let ours = pem_to_der(&sign_intermediate(&root, &csr_pem, 5).unwrap()).unwrap();
        assert!(mdm_pki::signed_by(&ours, &root_der));
        let info = mdm_pki::inspect(&ours).unwrap();
        assert!(info.is_ca);
        assert!(
            info.subject.contains("MyDM Device Identity CA"),
            "{}",
            info.subject
        );
        // The same request signed by keytool's code: same subject, same CA flag.
        let ring_root_key = crate::unb64(&root.key).unwrap();
        let theirs = mdm_pki::sign_intermediate(&root_der, &ring_root_key, &csr, 5).unwrap();
        let t = mdm_pki::inspect(&theirs).unwrap();
        assert_eq!(
            (t.subject, t.issuer, t.is_ca),
            (info.subject, info.issuer, info.is_ca)
        );
    }

    #[test]
    fn refuses_bad_requests_and_files() {
        let root = new_root("R", 20).unwrap();
        let (_, csr) = mdm_pki::new_intermediate_csr(mdm_pki::CaRole::Edge, "t").unwrap();
        // A flipped byte in the signed part breaks the request's signature.
        let mut bad = csr.clone();
        let i = bad.len() / 3;
        bad[i] ^= 1;
        assert!(sign_intermediate(&root, &pem("CERTIFICATE REQUEST", &bad), 5).is_err());
        assert!(sign_intermediate(&root, "not pem", 5).is_err());
        let mut wrong = root.clone();
        wrong.sha256 = "00".repeat(32);
        assert!(sign_intermediate(&wrong, &pem("CERTIFICATE REQUEST", &csr), 5).is_err());
    }
}
