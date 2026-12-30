// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The offline root CA, the next root of a rotation and the signing of intermediate CAs, as `mydmctl
//! keytool ca-root-new`, `ca-root-next` and `ca-sign-intermediate` do them (`mdm_pki::new_root`,
//! `mdm_pki::next_root`, `mdm_pki::sign_intermediate`), but with a
//! pure-Rust key (`p256`, `p384`, `rsa`), so the browser needs no C code. The certificates carry the same
//! extensions (tests compare them with `mdm-pki`'s), and the key file is `keytool`'s `RootCaFile`.
//!
//! The certificate request is checked here, not by rcgen (its check needs `ring`): an ECDSA P-256
//! or P-384 or RSA request signed by its own key, whose subject has only the names an intermediate request from
//! `mdm_pki::new_intermediate_csr` carries. Only that subject and key reach the certificate; every
//! extension comes from here.

use anyhow::{bail, Context, Result};
use p256::ecdsa::signature::{Signer, Verifier};
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyUsagePurpose,
    PublicKeyData, SerialNumber, SignatureAlgorithm, PKCS_ECDSA_P256_SHA256,
    PKCS_ECDSA_P384_SHA384, PKCS_RSA_SHA256,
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
    /// A next root only: its name and key signed by the root before it. Public; kept in the kit so a
    /// registration that was interrupted can be done from the kit alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cross_certificate_pem: Option<String>,
}

impl RootCaFile {
    /// The public half as `POST /api/v1/pki/roots` takes it.
    pub fn public(&self) -> serde_json::Value {
        match &self.cross_certificate_pem {
            Some(x) => {
                serde_json::json!({"certificate_pem": self.certificate_pem, "cross_certificate_pem": x})
            }
            None => serde_json::json!({"certificate_pem": self.certificate_pem}),
        }
    }
}

/// Key types a root CA made here can have, as `mdm_pki::KeyType` names them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyType {
    EcdsaP256,
    EcdsaP384,
    Rsa4096,
}

impl KeyType {
    pub fn parse(s: &str) -> Option<KeyType> {
        match s {
            "ecdsa-p256" => Some(KeyType::EcdsaP256),
            "ecdsa-p384" => Some(KeyType::EcdsaP384),
            "rsa-4096" => Some(KeyType::Rsa4096),
            _ => None,
        }
    }
}

/// A CA key for rcgen: P-256, P-384 or RSA (PKCS#1 v1.5 with SHA-256). One at a time, briefly.
#[allow(clippy::large_enum_variant)]
enum CaKey {
    P256(p256::ecdsa::SigningKey, Vec<u8>),
    P384(p384::ecdsa::SigningKey, Vec<u8>),
    Rsa(rsa::pkcs1v15::SigningKey<Sha256>, Vec<u8>),
}

impl CaKey {
    fn generate(t: KeyType) -> Result<CaKey> {
        let rng = &mut rand::rngs::OsRng;
        Ok(match t {
            KeyType::EcdsaP256 => Self::from_p256(p256::ecdsa::SigningKey::random(rng)),
            KeyType::EcdsaP384 => Self::from_p384(p384::ecdsa::SigningKey::random(rng)),
            KeyType::Rsa4096 => {
                Self::from_rsa(rsa::RsaPrivateKey::new(rng, 4096).context("making the RSA key")?)?
            }
        })
    }
    fn from_p256(sk: p256::ecdsa::SigningKey) -> CaKey {
        let point = sk
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec();
        CaKey::P256(sk, point)
    }
    fn from_p384(sk: p384::ecdsa::SigningKey) -> CaKey {
        let point = sk
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec();
        CaKey::P384(sk, point)
    }
    fn from_rsa(k: rsa::RsaPrivateKey) -> Result<CaKey> {
        use rsa::pkcs1::EncodeRsaPublicKey;
        let public = k
            .to_public_key()
            .to_pkcs1_der()
            .context("encoding the RSA key")?;
        Ok(CaKey::Rsa(
            rsa::pkcs1v15::SigningKey::<Sha256>::new(k),
            public.as_bytes().to_vec(),
        ))
    }
    /// The key of a root CA file (PKCS#8), whatever its type.
    fn from_pkcs8(der: &[u8]) -> Result<CaKey> {
        if let Ok(k) = p256::ecdsa::SigningKey::from_pkcs8_der(der) {
            return Ok(Self::from_p256(k));
        }
        if let Ok(k) = p384::ecdsa::SigningKey::from_pkcs8_der(der) {
            return Ok(Self::from_p384(k));
        }
        Self::from_rsa(
            rsa::RsaPrivateKey::from_pkcs8_der(der).context("bad key in the root CA file")?,
        )
    }
    fn to_pkcs8(&self) -> Result<Vec<u8>> {
        Ok(match self {
            CaKey::P256(k, _) => k.to_pkcs8_der()?.as_bytes().to_vec(),
            CaKey::P384(k, _) => k.to_pkcs8_der()?.as_bytes().to_vec(),
            CaKey::Rsa(k, _) => {
                let k: &rsa::RsaPrivateKey = k.as_ref();
                k.to_pkcs8_der()?.as_bytes().to_vec()
            }
        })
    }
}

impl PublicKeyData for CaKey {
    fn der_bytes(&self) -> &[u8] {
        match self {
            CaKey::P256(_, b) | CaKey::P384(_, b) | CaKey::Rsa(_, b) => b,
        }
    }
    fn algorithm(&self) -> &'static SignatureAlgorithm {
        match self {
            CaKey::P256(..) => &PKCS_ECDSA_P256_SHA256,
            CaKey::P384(..) => &PKCS_ECDSA_P384_SHA384,
            CaKey::Rsa(..) => &PKCS_RSA_SHA256,
        }
    }
}

impl rcgen::SigningKey for CaKey {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        use rsa::signature::SignatureEncoding;
        Ok(match self {
            CaKey::P256(k, _) => {
                let sig: p256::ecdsa::DerSignature = k.sign(msg);
                sig.as_bytes().to_vec()
            }
            CaKey::P384(k, _) => {
                let sig: p384::ecdsa::DerSignature = k.sign(msg);
                sig.as_bytes().to_vec()
            }
            CaKey::Rsa(k, _) => k.sign(msg).to_vec(),
        })
    }
}

/// The public key of a checked request: its bytes and its kind.
struct Point(Vec<u8>, &'static SignatureAlgorithm);

impl PublicKeyData for Point {
    fn der_bytes(&self) -> &[u8] {
        &self.0
    }
    fn algorithm(&self) -> &'static SignatureAlgorithm {
        self.1
    }
}

fn serial() -> SerialNumber {
    use rand::RngCore;
    let mut b = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut b);
    b[0] &= 0x7f; // positive
    SerialNumber::from_slice(&b)
}

pub(crate) fn pem(label: &str, der: &[u8]) -> String {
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

/// Standard base64, whitespace ignored (the inside of a PEM block).
pub(crate) fn base64_decode(s: &str) -> Option<Vec<u8>> {
    base64_lines::decode(s.trim_end_matches(['=', '\r', '\n', ' ']))
        .or_else(|| base64_lines::decode(s))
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

pub(crate) fn sha256_hex(der: &[u8]) -> String {
    hex::encode(Sha256::digest(der))
}

/// A new root CA, as `keytool ca-root-new --name <name> --years <years>`.
pub fn new_root(name: &str, years: i64) -> Result<RootCaFile> {
    new_root_for(name, None, None, KeyType::EcdsaP384, years)
}

/// A new root CA with `organization` as its O and `country` (two letters) as its C, as `keytool
/// ca-root-new --organization <org> --country <cc>`.
pub fn new_root_for(
    name: &str,
    organization: Option<&str>,
    country: Option<&str>,
    key: KeyType,
    years: i64,
) -> Result<RootCaFile> {
    let key = CaKey::generate(key)?;
    let mut p = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, name);
    dn.push(
        DnType::OrganizationName,
        // Same rule as `mdm_pki::organization_or_default` (mdm-pki needs ring, so not here).
        match organization.map(str::trim).filter(|o| !o.is_empty()) {
            Some(o) => o.chars().take(64).collect::<String>(),
            None => "MyDM".into(),
        },
    );
    // Same rule as `mdm_pki::country_code`: a two-letter code, else no C.
    if let Some(c) = country
        .map(|c| c.trim().to_ascii_uppercase())
        .filter(|c| c.len() == 2 && c.bytes().all(|b| b.is_ascii_uppercase()))
    {
        dn.push(DnType::CountryName, c);
    }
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
    let pkcs8 = key.to_pkcs8().context("encoding the key")?;
    Ok(RootCaFile {
        certificate_pem: pem("CERTIFICATE", cert.der()),
        sha256: sha256_hex(cert.der()),
        key: crate::b64(&pkcs8),
        cross_certificate_pem: None,
    })
}

/// A root CA file opened for signing: its key as an rcgen issuer with the certificate's own name and
/// key identifier (rcgen's reader of certificates needs `ring`, so x509-parser reads it here).
struct Opened {
    issuer: Issuer<'static, CaKey>,
    key_type: KeyType,
    subject: DistinguishedName,
    /// The subject's DER, byte for byte.
    subject_raw: Vec<u8>,
    not_after: i64,
}

fn open_root(root: &RootCaFile) -> Result<Opened> {
    let der = pem_to_der(&root.certificate_pem)?;
    if sha256_hex(&der) != root.sha256 {
        bail!("the root CA file is inconsistent");
    }
    let key = CaKey::from_pkcs8(&crate::unb64(&root.key).context("bad key in the root CA file")?)?;
    let (_, cert) = x509_parser::parse_x509_certificate(&der)
        .map_err(|_| anyhow::anyhow!("the root CA file's certificate can't be read"))?;
    if cert.public_key().subject_public_key.data.as_ref() != key.der_bytes() {
        bail!("the key in the root CA file is not the one of its certificate");
    }
    let ski = cert
        .extensions()
        .iter()
        .find_map(|e| match e.parsed_extension() {
            x509_parser::extensions::ParsedExtension::SubjectKeyIdentifier(k) => Some(k.0.to_vec()),
            _ => None,
        })
        .context("the root CA certificate has no key identifier")?;
    let subject = names(cert.subject(), "the root CA certificate")?;
    let mut p = CertificateParams::default();
    p.distinguished_name = subject.clone();
    p.key_usages = ca_usages();
    p.key_identifier_method = rcgen::KeyIdMethod::PreSpecified(ski);
    Ok(Opened {
        key_type: match key {
            CaKey::P256(..) => KeyType::EcdsaP256,
            CaKey::P384(..) => KeyType::EcdsaP384,
            CaKey::Rsa(..) => KeyType::Rsa4096,
        },
        issuer: Issuer::new(p, key),
        subject,
        subject_raw: cert.subject().as_raw().to_vec(),
        not_after: cert.validity().not_after.timestamp(),
    })
}

/// Checks that a root CA file's certificate and key belong together; returns the key's type.
pub(crate) fn check_key(root: &RootCaFile) -> Result<KeyType> {
    open_root(root).map(|o| o.key_type)
}

/// Checks that a root CA made elsewhere can be this server's root: what [`check_key`] checks, that
/// it may sign certificate authorities, hasn't ended, and has a key size the server takes.
pub(crate) fn check_root(root: &RootCaFile) -> Result<KeyType> {
    let opened = open_root(root)?;
    let der = pem_to_der(&root.certificate_pem)?;
    let (_, cert) = x509_parser::parse_x509_certificate(&der)
        .map_err(|_| anyhow::anyhow!("the root CA's certificate can't be read"))?;
    let path = cert
        .basic_constraints()
        .ok()
        .flatten()
        .context("this certificate is not a CA")?
        .value
        .path_len_constraint;
    if path == Some(0) {
        bail!("this root CA can't sign intermediate CAs (path length 0)");
    }
    if let Ok(Some(u)) = cert.key_usage() {
        if !u.value.key_cert_sign() {
            bail!("this root CA's key must not sign certificates (key usage)");
        }
    }
    let now = OffsetDateTime::now_utc().unix_timestamp();
    if opened.not_after <= now {
        bail!("this root CA has ended");
    }
    let key = crate::unb64(&root.key).context("bad key in the root CA file")?;
    if opened.key_type == KeyType::Rsa4096 && crate::formats::rsa_bits(&key) < Some(4096) {
        bail!("an RSA root CA needs a key of at least 4096 bits");
    }
    // Its name must come out of what it signs unchanged, or no chain builds: tried here, before
    // anything is registered.
    let trial = CertificateParams::default()
        .signed_by(&CaKey::generate(KeyType::EcdsaP256)?, &opened.issuer)?;
    let (_, trial) = x509_parser::parse_x509_certificate(trial.der())
        .map_err(|_| anyhow::anyhow!("this root CA can't sign here"))?;
    same_name(trial.issuer(), &opened.subject_raw)?;
    Ok(opened.key_type)
}

fn ca_usages() -> Vec<KeyUsagePurpose> {
    vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ]
}

/// Names must match the root's subject byte for byte, or chains won't build.
fn same_name(name: &x509_parser::x509::X509Name<'_>, root_subject: &[u8]) -> Result<()> {
    if name.as_raw() != root_subject {
        bail!("the root CA's name can't be copied exactly");
    }
    Ok(())
}

/// The next root of a rotation, as `keytool ca-root-next` (docs/design/root-ca-rotation.md): the old
/// root's subject and key family with a new key, and `cross_certificate_pem`, the new root's name and
/// key signed by the old one. A P-256 root is followed by a P-384 one, as in `mdm_pki::next_root`.
pub fn next_root_ca(old: &RootCaFile, years: i64) -> Result<RootCaFile> {
    let now = OffsetDateTime::now_utc();
    let opened = open_root(old)?;
    let old_end = OffsetDateTime::from_unix_timestamp(opened.not_after)
        .context("the old root's end date can't be read")?;
    if old_end <= now {
        bail!("the old root has ended");
    }
    let key = CaKey::generate(match opened.key_type {
        KeyType::Rsa4096 => KeyType::Rsa4096,
        KeyType::EcdsaP256 | KeyType::EcdsaP384 => KeyType::EcdsaP384,
    })?;
    let mut p = CertificateParams::default();
    p.distinguished_name = opened.subject.clone();
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(1));
    p.key_usages = ca_usages();
    p.not_before = now - Duration::hours(1);
    p.not_after = now + Duration::days(365 * years);
    p.serial_number = Some(serial());
    p.use_authority_key_identifier_extension = true;
    let cert = p.self_signed(&key)?;
    let (_, made) = x509_parser::parse_x509_certificate(cert.der())
        .map_err(|_| anyhow::anyhow!("the new certificate can't be read"))?;
    same_name(made.subject(), &opened.subject_raw)?;
    // The cross-signed certificate ends with the old root, and carries no path length: rustls counts
    // key rollover certificates, so a device that missed two rotations couldn't build the chain.
    p.serial_number = Some(serial());
    p.not_after = p.not_after.min(old_end);
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let cross = p.signed_by(&key, &opened.issuer)?;
    let pkcs8 = key.to_pkcs8().context("encoding the key")?;
    Ok(RootCaFile {
        certificate_pem: pem("CERTIFICATE", cert.der()),
        sha256: sha256_hex(cert.der()),
        key: crate::b64(&pkcs8),
        cross_certificate_pem: Some(pem("CERTIFICATE", cross.der())),
    })
}

/// Checks a certificate request and returns its subject and public key.
fn check_request(csr_der: &[u8]) -> Result<(DistinguishedName, Point)> {
    use x509_parser::oid_registry as o;
    use x509_parser::prelude::FromDer;
    let (_, csr) = x509_parser::certification_request::X509CertificationRequest::from_der(csr_der)
        .map_err(|_| anyhow::anyhow!("not a certificate request"))?;
    let info = &csr.certification_request_info;
    let spki = &info.subject_pki;
    let curve = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.as_oid().ok());
    let key = spki.subject_public_key.data.to_vec();
    let sig_alg = &csr.signature_algorithm.algorithm;
    let sig = &csr.signature_value.data;
    let bad_sig = || anyhow::anyhow!("the request's signature doesn't match its key");
    let alg = if spki.algorithm.algorithm == o::OID_KEY_TYPE_EC_PUBLIC_KEY
        && curve == Some(o::OID_EC_P256)
    {
        if *sig_alg != o::OID_SIG_ECDSA_WITH_SHA256 {
            bail!("a P-256 request must be signed with ECDSA and SHA-256");
        }
        let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(&key)
            .context("the request's key is not a P-256 point")?;
        let s =
            p256::ecdsa::Signature::from_der(sig).context("the request's signature is not DER")?;
        vk.verify(info.raw, &s).map_err(|_| bad_sig())?;
        &PKCS_ECDSA_P256_SHA256
    } else if spki.algorithm.algorithm == o::OID_KEY_TYPE_EC_PUBLIC_KEY
        && curve == Some(o::OID_NIST_EC_P384)
    {
        if *sig_alg != o::OID_SIG_ECDSA_WITH_SHA384 {
            bail!("a P-384 request must be signed with ECDSA and SHA-384");
        }
        let vk = p384::ecdsa::VerifyingKey::from_sec1_bytes(&key)
            .context("the request's key is not a P-384 point")?;
        let s =
            p384::ecdsa::Signature::from_der(sig).context("the request's signature is not DER")?;
        vk.verify(info.raw, &s).map_err(|_| bad_sig())?;
        &PKCS_ECDSA_P384_SHA384
    } else if spki.algorithm.algorithm == o::OID_PKCS1_RSAENCRYPTION {
        use rsa::pkcs1::DecodeRsaPublicKey;
        use rsa::traits::PublicKeyParts;
        if *sig_alg != o::OID_PKCS1_SHA256WITHRSA {
            bail!("an RSA request must be signed with SHA-256");
        }
        let pk = rsa::RsaPublicKey::from_pkcs1_der(&key)
            .context("the request's RSA key can't be read")?;
        if pk.size() * 8 < 4096 {
            bail!("the request's RSA key must have at least 4096 bits");
        }
        let vk = rsa::pkcs1v15::VerifyingKey::<Sha256>::new(pk);
        let s = rsa::pkcs1v15::Signature::try_from(sig.as_ref()).map_err(|_| bad_sig())?;
        vk.verify(info.raw, &s).map_err(|_| bad_sig())?;
        &PKCS_RSA_SHA256
    } else {
        bail!("the request's key must be ECDSA P-256 or P-384, or RSA");
    };
    Ok((names(&info.subject, "the request")?, Point(key, alg)))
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
                o if *o == x509_parser::oid_registry::OID_X509_COUNTRY_NAME => DnType::CountryName,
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
    let opened = open_root(root)?;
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
    let cert = p.signed_by(&point, &opened.issuer)?;
    let (_, made) = x509_parser::parse_x509_certificate(cert.der())
        .map_err(|_| anyhow::anyhow!("the new certificate can't be read"))?;
    same_name(made.issuer(), &opened.subject_raw)?;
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
        // With an organization, both name it the same way.
        let ours = new_root_for(
            "Example Root CA",
            Some(" Example Corp "),
            Some("sg"),
            KeyType::EcdsaP384,
            20,
        )
        .unwrap();
        let org = mdm_pki::Org {
            name: Some("Example Corp"),
            country: Some("SG"),
        };
        let (ring_org, _) =
            mdm_pki::new_root_for("Example Root CA", org, mdm_pki::KeyType::EcdsaP384, 20).unwrap();
        assert_eq!(
            mdm_pki::inspect(&pem_to_der(&ours.certificate_pem).unwrap())
                .unwrap()
                .subject,
            mdm_pki::inspect(&ring_org).unwrap().subject
        );
        // The browser signs an intermediate with C in both names.
        let (_, csr) = mdm_pki::new_intermediate_csr_for(
            mdm_pki::CaRole::Edge,
            "t",
            org,
            mdm_pki::KeyType::EcdsaP384,
        )
        .unwrap();
        let int = sign_intermediate(&ours, &pem("CERTIFICATE REQUEST", &csr), 5).unwrap();
        let int = pem_to_der(&int).unwrap();
        assert_eq!(mdm_pki::subject_org(&int).unwrap().1.as_deref(), Some("SG"));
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

    /// RSA 4096 and P-384 roots made here sign RSA and ECDSA intermediates that `mdm-pki` reads.
    #[test]
    fn rsa_and_p384_roots() {
        for (ours, theirs) in [
            (KeyType::Rsa4096, mdm_pki::KeyType::Rsa4096),
            (KeyType::EcdsaP384, mdm_pki::KeyType::EcdsaP384),
            (KeyType::EcdsaP256, mdm_pki::KeyType::EcdsaP256),
        ] {
            let root = new_root_for("R", Some("Example Corp"), None, ours, 20).unwrap();
            let der = pem_to_der(&root.certificate_pem).unwrap();
            assert_eq!(mdm_pki::KeyType::of_cert(&der).unwrap(), Some(theirs));
            for k in [
                mdm_pki::KeyType::Rsa4096,
                mdm_pki::KeyType::EcdsaP384,
                mdm_pki::KeyType::EcdsaP256,
            ] {
                let (_, csr) = mdm_pki::new_intermediate_csr_for(
                    mdm_pki::CaRole::ServerTls,
                    "t",
                    mdm_pki::Org::default(),
                    k,
                )
                .unwrap();
                let int = sign_intermediate(&root, &pem("CERTIFICATE REQUEST", &csr), 5).unwrap();
                let int = pem_to_der(&int).unwrap();
                assert!(mdm_pki::signed_by(&int, &der));
                assert_eq!(mdm_pki::KeyType::of_cert(&int).unwrap(), Some(k));
            }
            // keytool (ring) signs with the key made here too.
            let key = crate::unb64(&root.key).unwrap();
            let (_, csr) = mdm_pki::new_intermediate_csr(mdm_pki::CaRole::Edge, "t").unwrap();
            assert!(mdm_pki::signed_by(
                &mdm_pki::sign_intermediate(&der, &key, &csr, 5).unwrap(),
                &der
            ));
        }
    }

    /// A next root made here passes the server's own check, and its chain holds for a device that
    /// knows only the old root; the same for keytool's next root.
    #[test]
    fn next_roots_for_every_key_type() {
        for (old_type, new_type) in [
            (KeyType::EcdsaP256, mdm_pki::KeyType::EcdsaP384),
            (KeyType::EcdsaP384, mdm_pki::KeyType::EcdsaP384),
            (KeyType::Rsa4096, mdm_pki::KeyType::Rsa4096),
        ] {
            let der = |pem: &str| pem_to_der(pem).unwrap();
            let old = new_root_for("R", Some("Example Corp"), Some("SG"), old_type, 5).unwrap();
            let next = next_root_ca(&old, 20).unwrap();
            let (old_der, next_der) = (der(&old.certificate_pem), der(&next.certificate_pem));
            let cross = der(next.cross_certificate_pem.as_deref().unwrap());
            mdm_pki::check_next_root(&next_der, Some(&cross), &old_der).unwrap();
            assert_eq!(
                mdm_pki::KeyType::of_cert(&next_der).unwrap(),
                Some(new_type)
            );
            assert_ne!(next.sha256, old.sha256);
            let (n, x, o) = (
                mdm_pki::inspect(&next_der).unwrap(),
                mdm_pki::inspect(&cross).unwrap(),
                mdm_pki::inspect(&old_der).unwrap(),
            );
            assert_eq!(
                x.not_after, o.not_after,
                "the cross-signature ends with the old root"
            );
            assert!(n.not_after > o.not_after);
            // Public half: both certificates, no key.
            let public = next.public().to_string();
            assert!(public.contains("cross_certificate_pem") && !public.contains(&next.key));
            // An intermediate from the new root chains to both.
            let (_, csr) = mdm_pki::new_intermediate_csr(mdm_pki::CaRole::ServerTls, "t").unwrap();
            let int = sign_intermediate(&next, &pem("CERTIFICATE REQUEST", &csr), 5).unwrap();
            let roots = [
                mdm_pki::ChainRoot {
                    cert: old_der.clone(),
                    cross: None,
                },
                mdm_pki::ChainRoot {
                    cert: next_der.clone(),
                    cross: Some(cross.clone()),
                },
            ];
            assert_eq!(
                mdm_pki::chain_to_roots(&der(&int), &roots),
                vec![next_der.clone(), cross, old_der]
            );
            // And once more, from the next root, by keytool's code.
            let key = crate::unb64(&next.key).unwrap();
            let third = mdm_pki::next_root(&next_der, &key, 20).unwrap();
            mdm_pki::check_next_root(&third.cert, Some(&third.cross), &next_der).unwrap();
        }
    }

    #[test]
    fn no_next_root_from_a_wrong_or_ended_one() {
        let old = new_root("R", 5).unwrap();
        // Another root's key beside this certificate.
        let mixed = RootCaFile {
            key: new_root("R", 5).unwrap().key,
            ..old.clone()
        };
        let e = next_root_ca(&mixed, 20).unwrap_err().to_string();
        assert!(e.contains("not the one of its certificate"), "{e}");
        let ended = new_root("R", 0);
        // A root of 0 years ended when it was made.
        let e = next_root_ca(&ended.unwrap(), 20).unwrap_err().to_string();
        assert!(e.contains("ended"), "{e}");
    }
}
