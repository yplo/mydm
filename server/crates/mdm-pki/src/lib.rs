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

pub use rcgen::KeyPair;
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, CrlDistributionPoint,
    CustomExtension, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
    KeyUsagePurpose, SanType, SerialNumber, PKCS_ECDSA_P256_SHA256,
};
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};

pub mod cert_name;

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
    /// Code signing (docs/design/code-signing.md): issues the certificate that signs uploaded
    /// Windows programs and installers, and the local time-stamping authority's certificate.
    CodeSigning,
}

impl CaRole {
    pub fn as_str(self) -> &'static str {
        match self {
            CaRole::DeviceIdentity => "device_identity",
            CaRole::ServerTls => "server_tls",
            CaRole::Network => "network",
            CaRole::Edge => "edge",
            CaRole::Staging => "staging",
            CaRole::CodeSigning => "code_signing",
        }
    }
    pub fn parse(s: &str) -> Option<CaRole> {
        [
            CaRole::DeviceIdentity,
            CaRole::ServerTls,
            CaRole::Network,
            CaRole::Edge,
            CaRole::Staging,
            CaRole::CodeSigning,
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
            CaRole::CodeSigning => "MyDM Code Signing CA",
        }
    }
}

/// The two kinds of chain MyDM runs side by side (owner, 16 Dec 2026): ECDSA, which agents use,
/// and RSA, for clients and trust stores that want RSA. Each has its own root and intermediates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyFamily {
    Ecdsa,
    Rsa,
}

impl KeyFamily {
    pub fn as_str(self) -> &'static str {
        match self {
            KeyFamily::Ecdsa => "ecdsa",
            KeyFamily::Rsa => "rsa",
        }
    }
    pub fn parse(s: &str) -> Option<KeyFamily> {
        match s {
            "ecdsa" => Some(KeyFamily::Ecdsa),
            "rsa" => Some(KeyFamily::Rsa),
            _ => None,
        }
    }
    /// The key type new CAs and server certificates of this family get.
    pub fn key_type(self) -> KeyType {
        match self {
            KeyFamily::Ecdsa => KeyType::EcdsaP384,
            KeyFamily::Rsa => KeyType::Rsa4096,
        }
    }
}

/// Key types of MyDM's certificates. New CAs are ECDSA P-384 or RSA 4096; P-256 is what CAs made
/// before 16 Dec 2026 have, and what device keys (TPM, Android Keystore) are.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyType {
    EcdsaP256,
    EcdsaP384,
    Rsa4096,
}

impl KeyType {
    pub fn as_str(self) -> &'static str {
        match self {
            KeyType::EcdsaP256 => "ecdsa-p256",
            KeyType::EcdsaP384 => "ecdsa-p384",
            KeyType::Rsa4096 => "rsa-4096",
        }
    }
    pub fn parse(s: &str) -> Option<KeyType> {
        [KeyType::EcdsaP256, KeyType::EcdsaP384, KeyType::Rsa4096]
            .into_iter()
            .find(|k| k.as_str() == s)
    }
    pub fn family(self) -> KeyFamily {
        match self {
            KeyType::EcdsaP256 | KeyType::EcdsaP384 => KeyFamily::Ecdsa,
            KeyType::Rsa4096 => KeyFamily::Rsa,
        }
    }
    /// A new key of this type.
    pub fn generate(self) -> Result<KeyPair, PkiError> {
        Ok(match self {
            KeyType::EcdsaP256 => KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?,
            KeyType::EcdsaP384 => KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)?,
            KeyType::Rsa4096 => {
                // ring signs with RSA keys but can't make them.
                use rsa::pkcs8::EncodePrivateKey;
                let k = rsa::RsaPrivateKey::new(&mut rand::rngs::OsRng, 4096)
                    .map_err(|e| PkiError::Rule(format!("RSA key generation failed: {e}")))?;
                let der = k
                    .to_pkcs8_der()
                    .map_err(|e| PkiError::Rule(format!("RSA key encoding failed: {e}")))?;
                KeyPair::try_from(der.as_bytes())?
            }
        })
    }
    /// The key type of a certificate's public key; `None` for any other kind.
    pub fn of_cert(cert_der: &[u8]) -> Result<Option<KeyType>, PkiError> {
        use x509_parser::oid_registry as o;
        let (_, c) = x509_parser::parse_x509_certificate(cert_der)
            .map_err(|e| PkiError::Parse(e.to_string()))?;
        let spki = c.public_key();
        let alg = &spki.algorithm.algorithm;
        if *alg == o::OID_KEY_TYPE_EC_PUBLIC_KEY {
            let curve = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|p| p.as_oid().ok());
            return Ok(match curve {
                Some(c) if c == o::OID_EC_P256 => Some(KeyType::EcdsaP256),
                Some(c) if c == o::OID_NIST_EC_P384 => Some(KeyType::EcdsaP384),
                _ => None,
            });
        }
        if *alg == o::OID_PKCS1_RSAENCRYPTION {
            if let Ok(x509_parser::public_key::PublicKey::RSA(k)) = spki.parsed() {
                if k.key_size() >= 4096 {
                    return Ok(Some(KeyType::Rsa4096));
                }
            }
        }
        Ok(None)
    }
}

/// SHA-256 (lowercase hex) of a certificate's SubjectPublicKeyInfo, as encoded in the certificate.
/// Unlike the certificate's own hash it is the same for every certificate of that key: a re-signed
/// copy (another valid ECDSA signature over the same contents) has another hash but this one
/// (contract §50.6).
pub fn spki_sha256(cert_der: &[u8]) -> Result<String, PkiError> {
    let (_, c) = x509_parser::parse_x509_certificate(cert_der)
        .map_err(|e| PkiError::Parse(e.to_string()))?;
    Ok(sha256_hex(c.tbs_certificate.subject_pki.raw))
}

/// The family of a CA certificate's key (ECDSA of any size, or RSA of any size).
pub fn family_of(cert_der: &[u8]) -> Result<KeyFamily, PkiError> {
    use x509_parser::oid_registry as o;
    let (_, c) = x509_parser::parse_x509_certificate(cert_der)
        .map_err(|e| PkiError::Parse(e.to_string()))?;
    let alg = &c.public_key().algorithm.algorithm;
    if *alg == o::OID_KEY_TYPE_EC_PUBLIC_KEY {
        Ok(KeyFamily::Ecdsa)
    } else if *alg == o::OID_PKCS1_RSAENCRYPTION {
        Ok(KeyFamily::Rsa)
    } else {
        Err(PkiError::Rule(format!("unsupported key algorithm {alg}")))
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

/// The organization name (O) MyDM's CAs carry when none is given: the Organization setting
/// (`branding.organization`) when it is set, else this.
pub const DEFAULT_ORGANIZATION: &str = "MyDM";

/// The organization a CA names in its subject: O (the Organization setting, `branding.organization`)
/// and C (the Region setting, `locale.region`, an ISO 3166 two-letter code).
#[derive(Debug, Clone, Copy, Default)]
pub struct Org<'a> {
    pub name: Option<&'a str>,
    pub country: Option<&'a str>,
}

/// A two-letter country code for C (RFC 5280: ISO 3166 alpha-2), or nothing.
pub fn country_code(c: Option<&str>) -> Option<String> {
    let c = c?.trim().to_ascii_uppercase();
    (c.len() == 2 && c.bytes().all(|b| b.is_ascii_uppercase())).then_some(c)
}

/// The organization name to put in a CA's subject: `org` trimmed, or [`DEFAULT_ORGANIZATION`].
pub fn organization_or_default(org: Option<&str>) -> String {
    match org.map(str::trim).filter(|o| !o.is_empty()) {
        Some(o) => o.chars().take(64).collect(), // ub-organization-name (RFC 5280 Appendix A)
        None => DEFAULT_ORGANIZATION.into(),
    }
}

/// A new offline root CA (keytool only) with the default organization name. Returns
/// (certificate DER, private key PKCS#8 DER).
pub fn new_root(name: &str, years: i64) -> Result<(Vec<u8>, Vec<u8>), PkiError> {
    new_root_for(name, Org::default(), KeyType::EcdsaP384, years)
}

/// A new offline root CA (keytool only), naming `org` (O default [`DEFAULT_ORGANIZATION`], C when
/// given), with a `key` key. Returns (certificate DER, private key PKCS#8 DER).
pub fn new_root_for(
    name: &str,
    org: Org<'_>,
    key: KeyType,
    years: i64,
) -> Result<(Vec<u8>, Vec<u8>), PkiError> {
    let key = key.generate()?;
    let mut p = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, name);
    push_org(&mut dn, org);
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

/// A CA certificate's subject as rcgen names (the kinds MyDM's roots use).
fn subject_names(cert_der: &[u8]) -> Result<DistinguishedName, PkiError> {
    let (_, c) = x509_parser::parse_x509_certificate(cert_der)
        .map_err(|e| PkiError::Parse(e.to_string()))?;
    let mut dn = DistinguishedName::new();
    for a in c.subject().iter_attributes() {
        use x509_parser::oid_registry as o;
        let t = a.attr_type();
        let ty = if *t == o::OID_X509_COMMON_NAME {
            DnType::CommonName
        } else if *t == o::OID_X509_ORGANIZATION_NAME {
            DnType::OrganizationName
        } else if *t == o::OID_X509_ORGANIZATIONAL_UNIT {
            DnType::OrganizationalUnitName
        } else if *t == o::OID_X509_COUNTRY_NAME {
            DnType::CountryName
        } else {
            return Err(PkiError::Rule(format!(
                "the root's subject has a name of a kind that can't be repeated ({t})"
            )));
        };
        let v = a.as_str().map_err(|e| PkiError::Parse(e.to_string()))?;
        dn.push(ty, v);
    }
    Ok(dn)
}

/// The next root of a rotation and what the old root signs for it (keytool, offline).
pub struct NextRoot {
    /// The new self-signed root, DER.
    pub cert: Vec<u8>,
    /// Its private key, PKCS#8 DER.
    pub key: Vec<u8>,
    /// The new root's name and key signed by the old root, DER: devices that know only the old
    /// root reach the new one through it.
    pub cross: Vec<u8>,
}

/// Make the next root with the old one's subject and cross-sign it
/// (docs/design/root-ca-rotation.md). The same subject keeps the cross-signed certificate out of
/// the old root's path length (RFC 5280 §4.2.1.9 doesn't count self-issued certificates).
pub fn next_root(
    old_cert_der: &[u8],
    old_key_der: &[u8],
    years: i64,
) -> Result<NextRoot, PkiError> {
    let old_end = not_after(old_cert_der)?;
    let now = OffsetDateTime::now_utc();
    let old_end = OffsetDateTime::from_unix_timestamp(old_end.timestamp())
        .map_err(|e| PkiError::Parse(e.to_string()))?;
    if old_end <= now {
        return Err(PkiError::Rule("the old root has ended".into()));
    }
    if public_key_of(old_key_der)? != inspect(old_cert_der)?.public_key_der {
        return Err(PkiError::Rule(
            "the key is not the one of the old root's certificate".into(),
        ));
    }
    // Same family, newest key type: a P-256 root is followed by a P-384 one.
    let key = family_of(old_cert_der)?.key_type().generate()?;
    let mut p = CertificateParams::default();
    p.distinguished_name = subject_names(old_cert_der)?;
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(1));
    p.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    p.not_before = now - Duration::hours(1);
    p.not_after = now + Duration::days(365 * years);
    p.serial_number = Some(random_serial());
    p.use_authority_key_identifier_extension = true;
    let cert = p.self_signed(&key)?.der().to_vec();
    // Same name byte for byte, or path builders would not treat it as a rollover.
    if subject_der(&cert)? != subject_der(old_cert_der)? {
        return Err(PkiError::Rule(
            "the old root's subject can't be repeated exactly".into(),
        ));
    }
    p.serial_number = Some(random_serial());
    p.not_after = p.not_after.min(old_end);
    // No path length: rustls counts self-issued certificates against it, so a device that missed two
    // rotations could not build the chain. Intermediates keep theirs at 0.
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let issuer = Issuer::from_ca_cert_der(&old_cert_der.into(), KeyPair::try_from(old_key_der)?)?;
    let cross = p.signed_by(&key, &issuer)?.der().to_vec();
    Ok(NextRoot {
        cert,
        key: key.serialize_der(),
        cross,
    })
}

/// Checks a root of a rotation against an older one: same subject, and, when there is a
/// cross-signed certificate, that it is the new root's name and key signed by the old root.
pub fn check_next_root(
    new_der: &[u8],
    cross_der: Option<&[u8]>,
    old_der: &[u8],
) -> Result<(), PkiError> {
    let rule = |m: &str| Err(PkiError::Rule(m.into()));
    if subject_der(new_der)? != subject_der(old_der)? {
        return rule("the next root must have the same subject as the root it follows");
    }
    let Some(cross) = cross_der else {
        return Ok(());
    };
    let (new, x) = (inspect(new_der)?, inspect(cross)?);
    if !x.is_ca || x.public_key_der != new.public_key_der {
        return rule("the cross-signed certificate is not for the next root's key");
    }
    if subject_der(cross)? != subject_der(new_der)? {
        return rule("the cross-signed certificate has another subject than the next root");
    }
    if !signed_by(cross, old_der) {
        return rule("the cross-signed certificate is not signed by the old root");
    }
    Ok(())
}

/// A registered root as the server's TLS chain needs it.
#[derive(Debug, Clone)]
pub struct ChainRoot {
    pub cert: Vec<u8>,
    /// This root signed by an older one.
    pub cross: Option<Vec<u8>>,
}

/// What follows an intermediate in the server's TLS chain: the root that signed it, then for each
/// older root the cross-signed certificate and that root, so each certificate is signed by the
/// key of the next (the Android agent checks exactly that). Certificates past their end are left
/// out. Empty when no root signed the intermediate.
pub fn chain_to_roots(intermediate_der: &[u8], roots: &[ChainRoot]) -> Vec<Vec<u8>> {
    let now = chrono::Utc::now();
    let live = |der: &[u8]| not_after(der).is_ok_and(|t| t > now);
    let mut left: Vec<&ChainRoot> = roots.iter().filter(|r| live(&r.cert)).collect();
    let mut out: Vec<Vec<u8>> = vec![];
    let mut child = intermediate_der.to_vec();
    while let Some(i) = left.iter().position(|r| signed_by(&child, &r.cert)) {
        let r = left.remove(i);
        if !out.is_empty() {
            out.push(child);
        }
        out.push(r.cert.clone());
        match r.cross.as_ref().filter(|c| live(c)) {
            Some(c) => child = c.clone(),
            None => break,
        }
    }
    out
}

/// A new intermediate key and its CSR (server side) with the default organization name. Returns
/// (key PKCS#8 DER to wrap, CSR DER).
pub fn new_intermediate_csr(role: CaRole, tenant: &str) -> Result<(Vec<u8>, Vec<u8>), PkiError> {
    new_intermediate_csr_for(role, tenant, Org::default(), KeyType::EcdsaP384)
}

/// A new intermediate key and its CSR (server side), naming `org` (the Organization and Region
/// settings; O default [`DEFAULT_ORGANIZATION`]), with a `key` key; an RSA one says so in its CN.
/// Returns (key PKCS#8 DER to wrap, CSR DER).
pub fn new_intermediate_csr_for(
    role: CaRole,
    tenant: &str,
    org: Org<'_>,
    key: KeyType,
) -> Result<(Vec<u8>, Vec<u8>), PkiError> {
    let family = key.family();
    let key = key.generate()?;
    let mut p = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    match family {
        KeyFamily::Ecdsa => dn.push(DnType::CommonName, role.common_name()),
        KeyFamily::Rsa => dn.push(DnType::CommonName, format!("{} (RSA)", role.common_name())),
    }
    dn.push(DnType::OrganizationName, organization_or_default(org.name));
    dn.push(DnType::OrganizationalUnitName, format!("tenant {tenant}"));
    if let Some(c) = country_code(org.country) {
        dn.push(DnType::CountryName, c);
    }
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
    csr.params.not_after = clamp_to_issuer(
        OffsetDateTime::now_utc() + Duration::days(365 * years),
        root_cert_der,
    )?;
    csr.params.serial_number = Some(random_serial());
    csr.params.use_authority_key_identifier_extension = true;
    Ok(csr.signed_by(&issuer)?.der().to_vec())
}

/// Where relying parties fetch the issuing CA's certificate and its CRL, written into every
/// certificate an online intermediate issues: Authority Information Access `caIssuers`
/// (RFC 5280 §4.2.2.1) and CRL Distribution Points (§4.2.1.13). Both empty: neither extension.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IssuerLinks {
    /// URL of the issuing CA's certificate (DER).
    pub ca_issuers: Option<String>,
    /// URL of the issuing CA's CRL (DER).
    pub crl: Option<String>,
}

impl IssuerLinks {
    /// The server's own addresses for a CA: `<base>/pki/ca/<id>` and `<base>/pki/crl/<id>`, where
    /// `base` is `MDM_PKI_URL` or else `MDM_PUBLIC_URL`. No base: no links.
    pub fn for_ca(base: Option<&str>, ca_id: &str) -> IssuerLinks {
        match base
            .map(|b| b.trim().trim_end_matches('/'))
            .filter(|b| !b.is_empty())
        {
            Some(b) => IssuerLinks {
                ca_issuers: Some(format!("{b}/pki/ca/{ca_id}")),
                crl: Some(format!("{b}/pki/crl/{ca_id}")),
            },
            None => IssuerLinks::default(),
        }
    }

    fn apply(&self, p: &mut CertificateParams) {
        if let Some(crl) = &self.crl {
            p.crl_distribution_points = vec![CrlDistributionPoint {
                uris: vec![crl.clone()],
            }];
        }
        if let Some(url) = &self.ca_issuers {
            // AuthorityInfoAccessSyntax ::= SEQUENCE OF AccessDescription { accessMethod
            // id-ad-caIssuers, accessLocation [6] uniformResourceIdentifier IA5String }.
            const CA_ISSUERS: &[u8] = &[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x02];
            let uri = der_tlv(0x86, url.as_bytes());
            let desc = der_tlv(0x30, &[CA_ISSUERS, &uri].concat());
            p.custom_extensions.push(CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 5, 5, 7, 1, 1],
                der_tlv(0x30, &desc),
            ));
        }
    }
}

/// O, then C when there is one: the names a root carries after its CN.
fn push_org(dn: &mut DistinguishedName, org: Org<'_>) {
    dn.push(DnType::OrganizationName, organization_or_default(org.name));
    if let Some(c) = country_code(org.country) {
        dn.push(DnType::CountryName, c);
    }
}

/// Whether a CA certificate names `org` as the settings have it now: O equal to the organization
/// (when set) and C to the country (when set). For the upgrade check that asks to roll CAs.
pub fn names_org(cert_der: &[u8], org: Org<'_>) -> Result<bool, PkiError> {
    let (o, c) = subject_org(cert_der)?;
    let want_o = org.name.map(str::trim).filter(|n| !n.is_empty());
    let o_ok =
        want_o.is_none_or(|w| o.as_deref() == Some(organization_or_default(Some(w)).as_str()));
    let c_ok = country_code(org.country).is_none_or(|w| c.as_deref() == Some(w.as_str()));
    Ok(o_ok && c_ok)
}

/// A certificate never outlives the CA that signs it (RFC 5280 path validation would refuse it
/// from then on): `end`, or the issuer's own end when that comes first. Renewal before the issuer
/// ends is then the caller's lifetime rule (agents at 70 %, server certificates at two thirds).
fn clamp_to_issuer(end: OffsetDateTime, issuer_der: &[u8]) -> Result<OffsetDateTime, PkiError> {
    let issuer_end = OffsetDateTime::from_unix_timestamp(not_after(issuer_der)?.timestamp())
        .map_err(|e| PkiError::Parse(e.to_string()))?;
    Ok(end.min(issuer_end))
}

/// When a certificate starts and ends.
pub fn validity(
    cert_der: &[u8],
) -> Result<(chrono::DateTime<chrono::Utc>, chrono::DateTime<chrono::Utc>), PkiError> {
    use x509_parser::prelude::*;
    let (_, c) = X509Certificate::from_der(cert_der).map_err(|e| PkiError::Parse(e.to_string()))?;
    Ok((
        to_chrono(c.validity().not_before.to_datetime()),
        to_chrono(c.validity().not_after.to_datetime()),
    ))
}

/// The DNS names and IP addresses a server certificate is for (its subject alternative names), or
/// its common name when it lists none.
pub fn server_names(cert_der: &[u8]) -> Result<Vec<String>, PkiError> {
    use x509_parser::extensions::GeneralName;
    let (_, c) = x509_parser::parse_x509_certificate(cert_der)
        .map_err(|e| PkiError::Parse(e.to_string()))?;
    let mut out: Vec<String> = vec![];
    if let Ok(Some(san)) = c.subject_alternative_name() {
        for n in &san.value.general_names {
            match n {
                GeneralName::DNSName(s) => out.push(s.to_string()),
                GeneralName::IPAddress(b) => {
                    if let Ok(v4) = <[u8; 4]>::try_from(*b) {
                        out.push(std::net::Ipv4Addr::from(v4).to_string());
                    } else if let Ok(v6) = <[u8; 16]>::try_from(*b) {
                        out.push(std::net::Ipv6Addr::from(v6).to_string());
                    }
                }
                _ => {}
            }
        }
    }
    if out.is_empty() {
        out.extend(
            c.subject()
                .iter_common_name()
                .filter_map(|a| a.as_str().ok())
                .map(String::from),
        );
    }
    Ok(out)
}

/// One DER element: tag, definite length, content.
fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = content.len();
    if n < 0x80 {
        out.push(n as u8);
    } else {
        let len = n.to_be_bytes();
        let skip = len.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (len.len() - skip) as u8);
        out.extend_from_slice(&len[skip..]);
    }
    out.extend_from_slice(content);
    out
}

/// The organization (O) and country (C) of a certificate's subject: a CA's are copied into the
/// certificates it issues, so leaf names match their issuer's.
pub fn subject_org(ca_cert_der: &[u8]) -> Result<(Option<String>, Option<String>), PkiError> {
    use x509_parser::oid_registry as o;
    let (_, c) = x509_parser::parse_x509_certificate(ca_cert_der)
        .map_err(|e| PkiError::Parse(e.to_string()))?;
    let first = |oid: &x509_parser::der_parser::oid::Oid| {
        c.subject()
            .iter_attributes()
            .find(|a| a.attr_type() == oid)
            .and_then(|a| a.as_str().ok())
            .map(str::to_string)
    };
    Ok((
        first(&o::OID_X509_ORGANIZATION_NAME),
        first(&o::OID_X509_COUNTRY_NAME),
    ))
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
    links: &IssuerLinks,
) -> Result<Issued, PkiError> {
    issue_client_cert(
        ca_cert_der,
        ca_key_der,
        csr_der,
        links,
        tenant_id,
        "device",
        device_id,
        None,
        days,
    )
}

/// Issue a network certificate (company Wi-Fi with EAP-TLS, the `network` intermediate): subject CN
/// and URI SAN (`urn:mydm:network:<tenant>:<device>`) carry the server-assigned device ID.
pub fn issue_network_cert(
    ca_cert_der: &[u8],
    ca_key_der: &[u8],
    csr_der: &[u8],
    tenant_id: &str,
    device_id: &str,
    days: i64,
    links: &IssuerLinks,
) -> Result<Issued, PkiError> {
    issue_client_cert(
        ca_cert_der,
        ca_key_der,
        csr_der,
        links,
        tenant_id,
        "network",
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
    links: &IssuerLinks,
) -> Result<Issued, PkiError> {
    issue_client_cert(
        ca_cert_der,
        ca_key_der,
        csr_der,
        links,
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
    links: &IssuerLinks,
) -> Result<Issued, PkiError> {
    issue_client_cert(
        ca_cert_der,
        ca_key_der,
        csr_der,
        links,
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
#[allow(clippy::too_many_arguments)]
pub fn issue_device_user_cert(
    ca_cert_der: &[u8],
    ca_key_der: &[u8],
    csr_der: &[u8],
    tenant_id: &str,
    device_id: &str,
    person_id: &str,
    days: i64,
    links: &IssuerLinks,
) -> Result<Issued, PkiError> {
    issue_client_cert(
        ca_cert_der,
        ca_key_der,
        csr_der,
        links,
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
    links: &IssuerLinks,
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
    let (org, country) = subject_org(ca_cert_der)?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, name.unwrap_or(device_id));
    if let Some(o) = org {
        dn.push(DnType::OrganizationName, o);
    }
    dn.push(
        DnType::OrganizationalUnitName,
        format!("tenant {tenant_id}"),
    );
    if let Some(c) = country {
        dn.push(DnType::CountryName, c);
    }
    p.distinguished_name = dn;
    p.subject_alt_names = vec![SanType::URI(
        format!("urn:mydm:{kind}:{tenant_id}:{device_id}").try_into()?,
    )];
    p.is_ca = IsCa::ExplicitNoCa;
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let now = OffsetDateTime::now_utc();
    p.not_before = now - Duration::hours(1);
    p.not_after = clamp_to_issuer(now + Duration::days(days), ca_cert_der)?;
    let end = p.not_after;
    let serial = random_serial();
    p.serial_number = Some(serial.clone());
    p.use_authority_key_identifier_extension = true;
    links.apply(&mut p);
    csr.params = p;
    let cert = csr.signed_by(&issuer)?;
    let der = cert.der().to_vec();
    Ok(Issued {
        sha256: sha256_hex(&der),
        serial_hex: hex::encode(serial.as_ref()),
        not_before: to_chrono(now - Duration::hours(1)),
        not_after: to_chrono(end),
        der,
    })
}

/// What a certificate from the code-signing CA is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningPurpose {
    /// Authenticode signatures on Windows programs and installers: EKU codeSigning.
    CodeSigning,
    /// The local RFC 3161 time-stamping authority: EKU timeStamping only, marked critical as
    /// RFC 3161 §2.3 requires (OpenSSL and Windows refuse a time-stamp signer without it).
    Timestamping,
}

impl SigningPurpose {
    pub fn as_str(self) -> &'static str {
        match self {
            SigningPurpose::CodeSigning => "code_signing",
            SigningPurpose::Timestamping => "timestamping",
        }
    }
    pub fn parse(s: &str) -> Option<SigningPurpose> {
        [SigningPurpose::CodeSigning, SigningPurpose::Timestamping]
            .into_iter()
            .find(|p| p.as_str() == s)
    }
}

/// A new key for a signing certificate of `family`. An RSA one takes seconds to make.
pub fn new_signing_key(family: KeyFamily) -> Result<KeyPair, PkiError> {
    match family {
        KeyFamily::Ecdsa => KeyType::EcdsaP256,
        KeyFamily::Rsa => KeyType::Rsa4096,
    }
    .generate()
}

/// Issue a code-signing or time-stamping certificate from the code-signing CA for `key`
/// ([`new_signing_key`], of the CA's family; the server keeps it, wrapped under the KEK). The subject is `name` with the CA's
/// organization and country, so Windows shows the organization as the publisher. Returns the
/// certificate and the key (PKCS#8 DER).
pub fn issue_signing_cert(
    ca_cert_der: &[u8],
    ca_key_der: &[u8],
    key: &KeyPair,
    purpose: SigningPurpose,
    name: &str,
    days: i64,
    links: &IssuerLinks,
) -> Result<(Issued, Vec<u8>), PkiError> {
    if name.trim().is_empty() || name.len() > 64 {
        return Err(PkiError::Rule(
            "a signing certificate's name must be 1 to 64 characters".into(),
        ));
    }
    // A signature is only as strong as the weakest key it rests on.
    if (key.algorithm() == &rcgen::PKCS_RSA_SHA256) != (family_of(ca_cert_der)? == KeyFamily::Rsa) {
        return Err(PkiError::Rule(
            "a signing certificate has the same kind of key as its CA".into(),
        ));
    }
    let ca_key = KeyPair::try_from(ca_key_der)?;
    let issuer = Issuer::from_ca_cert_der(&ca_cert_der.into(), ca_key)?;
    let mut p = CertificateParams::default();
    let (org, country) = subject_org(ca_cert_der)?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, name.trim());
    if let Some(o) = org {
        dn.push(DnType::OrganizationName, o);
    }
    if let Some(c) = country {
        dn.push(DnType::CountryName, c);
    }
    p.distinguished_name = dn;
    p.is_ca = IsCa::ExplicitNoCa;
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    match purpose {
        SigningPurpose::CodeSigning => {
            p.extended_key_usages = vec![ExtendedKeyUsagePurpose::CodeSigning];
        }
        SigningPurpose::Timestamping => {
            // extKeyUsage (2.5.29.37), critical: SEQUENCE { id-kp-timeStamping 1.3.6.1.5.5.7.3.8 }
            let mut eku = CustomExtension::from_oid_content(
                &[2, 5, 29, 37],
                vec![
                    0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08,
                ],
            );
            eku.set_criticality(true);
            p.custom_extensions.push(eku);
        }
    }
    let now = OffsetDateTime::now_utc();
    p.not_before = now - Duration::hours(1);
    p.not_after = now + Duration::days(days);
    // Never past the CA: Windows refuses a chain where the leaf outlives its issuer.
    let ca_end = not_after(ca_cert_der)?;
    if to_chrono(p.not_after) > ca_end {
        p.not_after = OffsetDateTime::from_unix_timestamp(ca_end.timestamp())
            .map_err(|e| PkiError::Parse(e.to_string()))?;
    }
    if p.not_after <= now {
        return Err(PkiError::Rule("the code-signing CA has ended".into()));
    }
    let serial = random_serial();
    p.serial_number = Some(serial.clone());
    p.use_authority_key_identifier_extension = true;
    links.apply(&mut p);
    let cert = p.signed_by(key, &issuer)?;
    let der = cert.der().to_vec();
    Ok((
        Issued {
            sha256: sha256_hex(&der),
            serial_hex: hex::encode(serial.as_ref()),
            not_before: to_chrono(p.not_before),
            not_after: to_chrono(p.not_after),
            der,
        },
        key.serialize_der(),
    ))
}

/// A new RSA-2048 key with a self-signed certificate for it, for signing in as a client at another
/// server (`private_key_jwt` at an identity provider; docs/design/identity-sso-and-sign-in-security.md).
/// Nobody checks a chain: the certificate only carries the public key and an end date to the place
/// it is uploaded to. Returns the certificate and the key as PKCS#1 DER.
pub fn new_client_cert(name: &str, days: i64) -> Result<(Issued, Vec<u8>), PkiError> {
    use rsa::pkcs1::EncodeRsaPrivateKey;
    use rsa::pkcs8::EncodePrivateKey;
    if name.trim().is_empty() || name.len() > 64 {
        return Err(PkiError::Rule(
            "a certificate's name must be 1 to 64 characters".into(),
        ));
    }
    let failed = |e: String| PkiError::Rule(format!("RSA key generation failed: {e}"));
    let rsa =
        rsa::RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048).map_err(|e| failed(e.to_string()))?;
    let pkcs8 = rsa.to_pkcs8_der().map_err(|e| failed(e.to_string()))?;
    let pkcs1 = rsa.to_pkcs1_der().map_err(|e| failed(e.to_string()))?;
    let key = KeyPair::try_from(pkcs8.as_bytes())?;
    let mut p = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, name.trim());
    p.distinguished_name = dn;
    p.is_ca = IsCa::ExplicitNoCa;
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let now = OffsetDateTime::now_utc();
    p.not_before = now - Duration::hours(1);
    p.not_after = now + Duration::days(days);
    let serial = random_serial();
    p.serial_number = Some(serial.clone());
    let der = p.self_signed(&key)?.der().to_vec();
    Ok((
        Issued {
            sha256: sha256_hex(&der),
            serial_hex: hex::encode(serial.as_ref()),
            not_before: to_chrono(p.not_before),
            not_after: to_chrono(p.not_after),
            der,
        },
        pkcs1.as_bytes().to_vec(),
    ))
}

/// The modulus and exponent (big-endian, without leading zeros) of a certificate's RSA key.
pub fn rsa_public_key(cert_der: &[u8]) -> Result<(Vec<u8>, Vec<u8>), PkiError> {
    let (_, c) = x509_parser::parse_x509_certificate(cert_der)
        .map_err(|e| PkiError::Parse(e.to_string()))?;
    let bare = |b: &[u8]| {
        let zeros = b.iter().take_while(|x| **x == 0).count();
        b[zeros..].to_vec()
    };
    match c.public_key().parsed() {
        Ok(x509_parser::public_key::PublicKey::RSA(k)) => Ok((bare(k.modulus), bare(k.exponent))),
        _ => Err(PkiError::Rule("not an RSA certificate".into())),
    }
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
    links: &IssuerLinks,
) -> Result<(Vec<u8>, Vec<u8>), PkiError> {
    let ca_key = KeyPair::try_from(ca_key_der)?;
    let issuer = Issuer::from_ca_cert_der(&ca_cert_der.into(), ca_key)?;
    // The issuer's family: P-384 under an ECDSA CA, RSA 4096 under an RSA one.
    let key = family_of(ca_cert_der)?.key_type().generate()?;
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
    let (org, country) = subject_org(ca_cert_der)?;
    let mut dn = DistinguishedName::new();
    dn.push(
        DnType::CommonName,
        names.first().cloned().unwrap_or_else(|| "mdm".into()),
    );
    if let Some(o) = org {
        dn.push(DnType::OrganizationName, o);
    }
    if let Some(c) = country {
        dn.push(DnType::CountryName, c);
    }
    p.distinguished_name = dn;
    p.is_ca = IsCa::ExplicitNoCa;
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    p.not_before = OffsetDateTime::now_utc() - Duration::hours(1);
    p.not_after = clamp_to_issuer(
        OffsetDateTime::now_utc() + Duration::days(days),
        ca_cert_der,
    )?;
    p.serial_number = Some(random_serial());
    p.use_authority_key_identifier_extension = true;
    links.apply(&mut p);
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
    fn a_client_certificate_carries_its_own_rsa_key() {
        use rsa::pkcs1::DecodeRsaPrivateKey;
        use rsa::traits::PublicKeyParts;
        let (cert, key) = new_client_cert("MyDM", 730).unwrap();
        assert!(signed_by(&cert.der, &cert.der), "self-signed");
        assert!(!inspect(&cert.der).unwrap().is_ca);
        assert!(cert.not_after > chrono::Utc::now() + chrono::Duration::days(729));
        let key = rsa::RsaPrivateKey::from_pkcs1_der(&key).unwrap();
        let (n, e) = rsa_public_key(&cert.der).unwrap();
        assert_eq!(n, key.n().to_bytes_be());
        assert_eq!(n.len(), 256);
        assert_eq!(e, key.e().to_bytes_be());
        assert!(new_client_cert("", 730).is_err());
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

        let issued = issue_device_cert(
            &int,
            &int_key,
            &device_csr(),
            "t1",
            "dev-123",
            365,
            &IssuerLinks::default(),
        )
        .unwrap();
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

        let (srv, _k) = issue_server_cert(
            &int,
            &int_key,
            &["mdm.lan".into(), "127.0.0.1".into()],
            90,
            &IssuerLinks::default(),
        )
        .unwrap();
        assert!(signed_by(&srv, &int));
        let pem = der_to_pem(&root);
        assert_eq!(pem_to_der(&pem).unwrap(), root);
    }

    #[test]
    fn code_signing_and_time_stamping_certificates() {
        use x509_parser::extensions::ParsedExtension;
        let (root, root_key) = new_root("Test Root", 15).unwrap();
        let (ca_key, csr) = new_intermediate_csr(CaRole::CodeSigning, "t1").unwrap();
        let leaf_key = new_signing_key(KeyFamily::Ecdsa).unwrap();
        let ca = sign_intermediate(&root, &root_key, &csr, 5).unwrap();
        assert!(inspect(&ca)
            .unwrap()
            .subject
            .contains("MyDM Code Signing CA"));
        assert_eq!(CaRole::parse("code_signing"), Some(CaRole::CodeSigning));
        let links = IssuerLinks::for_ca(Some("https://mdm.lan"), "ca1");
        for purpose in [SigningPurpose::CodeSigning, SigningPurpose::Timestamping] {
            let (issued, key) = issue_signing_cert(
                &ca,
                &ca_key,
                &leaf_key,
                purpose,
                "Example Ltd code signing",
                9999,
                &links,
            )
            .unwrap();
            assert!(signed_by(&issued.der, &ca));
            // Capped at the CA's own end.
            assert!(issued.not_after <= not_after(&ca).unwrap());
            assert_eq!(
                public_key_of(&key).unwrap(),
                inspect(&issued.der).unwrap().public_key_der
            );
            let (_, c) = x509_parser::parse_x509_certificate(&issued.der).unwrap();
            assert!(!c.is_ca());
            let eku = c
                .extensions()
                .iter()
                .find_map(|e| match e.parsed_extension() {
                    ParsedExtension::ExtendedKeyUsage(u) => Some((e.critical, u.clone())),
                    _ => None,
                })
                .unwrap();
            match purpose {
                SigningPurpose::CodeSigning => assert!(eku.1.code_signing && !eku.1.time_stamping),
                SigningPurpose::Timestamping => {
                    assert!(eku.0, "timeStamping EKU must be critical");
                    assert!(eku.1.time_stamping && !eku.1.code_signing);
                }
            }
        }
        let issue = |key: &KeyPair, name: &str| {
            issue_signing_cert(
                &ca,
                &ca_key,
                key,
                SigningPurpose::CodeSigning,
                name,
                30,
                &links,
            )
        };
        assert!(issue(&leaf_key, " ").is_err());
        // Never an RSA key below the ECDSA chain.
        let rsa = new_signing_key(KeyFamily::Rsa).unwrap();
        assert!(issue(&rsa, "Example Ltd").is_err());
    }

    fn server_chain(root: &[u8], key: &[u8]) -> Vec<u8> {
        let (_, csr) = new_intermediate_csr(CaRole::ServerTls, "t1").unwrap();
        sign_intermediate(root, key, &csr, 5).unwrap()
    }

    #[test]
    fn next_root_is_cross_signed_and_chains_link_by_link() {
        let (r1, k1) = new_root("Test Root", 15).unwrap();
        let two = next_root(&r1, &k1, 15).unwrap();
        check_next_root(&two.cert, Some(&two.cross), &r1).unwrap();
        check_next_root(&two.cert, None, &r1).unwrap();
        assert_eq!(subject_der(&two.cert).unwrap(), subject_der(&r1).unwrap());
        // The cross-signed certificate can't outlive the root that signed it.
        assert!(not_after(&two.cross).unwrap() <= not_after(&r1).unwrap());
        let three = next_root(&two.cert, &two.key, 15).unwrap();
        let roots = [
            ChainRoot {
                cert: r1.clone(),
                cross: None,
            },
            ChainRoot {
                cert: two.cert.clone(),
                cross: Some(two.cross.clone()),
            },
            ChainRoot {
                cert: three.cert.clone(),
                cross: Some(three.cross.clone()),
            },
        ];
        // Before the switch: only the root that signed the intermediate.
        let old = server_chain(&r1, &k1);
        assert_eq!(chain_to_roots(&old, &roots), vec![r1.clone()]);
        // After two rotations every older root is still reached, each link signed by the next.
        let int = server_chain(&three.cert, &three.key);
        let chain = chain_to_roots(&int, &roots);
        assert_eq!(
            chain,
            vec![
                three.cert.clone(),
                three.cross.clone(),
                two.cert.clone(),
                two.cross.clone(),
                r1.clone()
            ]
        );
        assert!(signed_by(&int, &chain[0]));
        assert!(chain.windows(2).all(|w| signed_by(&w[0], &w[1])));
        // A root nobody registered: nothing to add.
        let (other, ok) = new_root("Other", 1).unwrap();
        assert!(chain_to_roots(&server_chain(&other, &ok), &roots).is_empty());
    }

    #[test]
    fn a_wrong_next_root_is_refused() {
        let (r1, k1) = new_root("Test Root", 15).unwrap();
        let two = next_root(&r1, &k1, 15).unwrap();
        let (renamed, _) = new_root("Another name", 15).unwrap();
        assert!(check_next_root(&renamed, None, &r1).is_err());
        // Same name, but the cross-signed certificate is for another key, or by another root.
        let other = next_root(&r1, &k1, 15).unwrap();
        assert!(check_next_root(&two.cert, Some(&other.cross), &r1).is_err());
        let (stranger, sk) = new_root("Test Root", 15).unwrap();
        let by_stranger = next_root(&stranger, &sk, 15).unwrap();
        assert!(check_next_root(&by_stranger.cert, Some(&by_stranger.cross), &r1).is_err());
        assert!(next_root(&r1, &sk, 15).is_err(), "not the old root's key");
    }

    #[test]
    fn rejects_garbage_csr() {
        let (root, root_key) = new_root("Test Root", 1).unwrap();
        assert!(issue_device_cert(
            &root,
            &root_key,
            b"nope",
            "t",
            "d",
            1,
            &IssuerLinks::default()
        )
        .is_err());
    }

    /// Every extension and name a certificate of the chain carries (RFC 5280 profile).
    #[test]
    fn certificates_carry_issuer_links_and_names() {
        use x509_parser::extensions::{DistributionPointName, GeneralName, ParsedExtension};
        use x509_parser::oid_registry as o;
        let (root, root_key) = new_root_for(
            "Example Root CA",
            Org {
                name: Some("Example Corp"),
                country: Some("sg"),
            },
            KeyType::EcdsaP384,
            15,
        )
        .unwrap();
        let (int_key, csr) = new_intermediate_csr_for(
            CaRole::DeviceIdentity,
            "t1",
            Org {
                name: Some(" Example Corp "),
                country: Some("SG"),
            },
            KeyType::EcdsaP384,
        )
        .unwrap();
        let int = sign_intermediate(&root, &root_key, &csr, 5).unwrap();
        let links = IssuerLinks::for_ca(Some("http://mdm.example:8080/"), "ca-1");
        assert_eq!(
            links.ca_issuers.as_deref(),
            Some("http://mdm.example:8080/pki/ca/ca-1")
        );
        let dev = issue_device_cert(&int, &int_key, &device_csr(), "t1", "dev-1", 365, &links)
            .unwrap()
            .der;
        let (srv, _) = issue_server_cert(&int, &int_key, &["mdm.lan".into()], 90, &links).unwrap();

        fn parse(der: &[u8]) -> x509_parser::certificate::X509Certificate<'_> {
            x509_parser::parse_x509_certificate(der).unwrap().1
        }
        let org = |c: &x509_parser::certificate::X509Certificate<'_>| {
            c.subject()
                .iter_organization()
                .next()
                .map(|a| a.as_str().unwrap().to_string())
        };
        let (r, i) = (parse(&root), parse(&int));
        assert_eq!(org(&r).as_deref(), Some("Example Corp"));
        for der in [&root, &int] {
            assert_eq!(subject_org(der).unwrap().1.as_deref(), Some("SG"));
            let want = |name, country| Org { name, country };
            assert!(names_org(der, want(Some("Example Corp"), Some("SG"))).unwrap());
            assert!(names_org(der, want(None, None)).unwrap());
            assert!(!names_org(der, want(Some("Other"), None)).unwrap());
            assert!(!names_org(der, want(None, Some("DE"))).unwrap());
        }
        assert_eq!(country_code(Some("sgp")), None);
        assert_eq!(country_code(Some(" de ")).as_deref(), Some("DE"));
        assert_eq!(org(&i).as_deref(), Some("Example Corp"));
        assert_eq!(i.issuer(), r.subject());
        assert_eq!(
            i.basic_constraints()
                .unwrap()
                .unwrap()
                .value
                .path_len_constraint,
            Some(0)
        );
        assert_eq!(
            r.basic_constraints()
                .unwrap()
                .unwrap()
                .value
                .path_len_constraint,
            Some(1)
        );
        for c in [&r, &i] {
            let ku = c.key_usage().unwrap().unwrap().value;
            assert!(ku.key_cert_sign() && ku.crl_sign());
        }

        for (der, server) in [(&dev, false), (&srv, true)] {
            let c = parse(der);
            assert_eq!(c.issuer(), i.subject());
            assert_eq!(org(&c).as_deref(), Some("Example Corp"));
            assert_eq!(subject_org(der).unwrap().1.as_deref(), Some("SG"));
            assert!(!c.is_ca());
            let eku = c.extended_key_usage().unwrap().unwrap().value;
            assert_eq!((eku.server_auth, eku.client_auth), (server, !server));
            assert!(c.subject_alternative_name().unwrap().is_some());
            let (mut ski, mut aki, mut aia, mut cdp) = (false, false, None, None);
            for e in c.extensions() {
                match e.parsed_extension() {
                    ParsedExtension::SubjectKeyIdentifier(_) => ski = true,
                    ParsedExtension::AuthorityKeyIdentifier(_) => aki = true,
                    ParsedExtension::AuthorityInfoAccess(a) => {
                        assert!(!e.critical);
                        let d = &a.accessdescs[0];
                        assert_eq!(d.access_method, o::OID_PKIX_ACCESS_DESCRIPTOR_CA_ISSUERS);
                        if let GeneralName::URI(u) = d.access_location {
                            aia = Some(u.to_string());
                        }
                    }
                    ParsedExtension::CRLDistributionPoints(p) => {
                        if let Some(DistributionPointName::FullName(n)) =
                            &p.points[0].distribution_point
                        {
                            if let GeneralName::URI(u) = n[0] {
                                cdp = Some(u.to_string());
                            }
                        }
                    }
                    _ => {}
                }
            }
            assert!(ski && aki);
            assert_eq!(aia.as_deref(), Some("http://mdm.example:8080/pki/ca/ca-1"));
            assert_eq!(cdp.as_deref(), Some("http://mdm.example:8080/pki/crl/ca-1"));
        }

        // No address configured: no links, and the default organization.
        assert_eq!(IssuerLinks::for_ca(None, "x"), IssuerLinks::default());
        assert_eq!(IssuerLinks::for_ca(Some(" "), "x"), IssuerLinks::default());
        assert_eq!(organization_or_default(Some("  ")), DEFAULT_ORGANIZATION);
        let plain = issue_device_cert(
            &int,
            &int_key,
            &device_csr(),
            "t1",
            "d",
            1,
            &IssuerLinks::default(),
        )
        .unwrap();
        assert!(parse(&plain.der).extensions().iter().all(|e| !matches!(
            e.parsed_extension(),
            ParsedExtension::AuthorityInfoAccess(_) | ParsedExtension::CRLDistributionPoints(_)
        )));
    }

    #[test]
    fn certificates_end_with_their_issuer() {
        let (root, root_key) = new_root("Test Root", 1).unwrap();
        let (int_key, csr) = new_intermediate_csr(CaRole::DeviceIdentity, "t1").unwrap();
        let int = sign_intermediate(&root, &root_key, &csr, 5).unwrap();
        assert!(not_after(&int).unwrap() <= not_after(&root).unwrap());
        let links = IssuerLinks::default();
        let dev = issue_device_cert(&int, &int_key, &device_csr(), "t", "d", 1095, &links).unwrap();
        assert_eq!(dev.not_after, not_after(&dev.der).unwrap());
        assert!(dev.not_after <= not_after(&int).unwrap());
        let (srv, _) = issue_server_cert(&int, &int_key, &["a".into()], 900, &links).unwrap();
        assert!(not_after(&srv).unwrap() <= not_after(&int).unwrap());
        let (start, end) = validity(&srv).unwrap();
        assert!(start < end);
    }

    #[test]
    fn long_der_lengths() {
        assert_eq!(der_tlv(0x04, &[0; 3]), [0x04, 3, 0, 0, 0]);
        let long = der_tlv(0x04, &[0; 300]);
        assert_eq!(&long[..4], &[0x04, 0x82, 0x01, 0x2c]);
        assert_eq!(long.len(), 304);
    }

    /// RSA 4096 and ECDSA P-384 chains, and an old P-256 root followed by a P-384 one.
    #[test]
    fn rsa_and_ecdsa_chains() {
        let (root, root_key) =
            new_root_for("RSA Root", Org::default(), KeyType::Rsa4096, 20).unwrap();
        assert_eq!(KeyType::of_cert(&root).unwrap(), Some(KeyType::Rsa4096));
        assert_eq!(family_of(&root).unwrap(), KeyFamily::Rsa);
        let (int_key, csr) =
            new_intermediate_csr_for(CaRole::ServerTls, "t1", Org::default(), KeyType::Rsa4096)
                .unwrap();
        let int = sign_intermediate(&root, &root_key, &csr, 5).unwrap();
        assert!(signed_by(&int, &root));
        assert!(inspect(&int).unwrap().subject.contains("(RSA)"));
        let (srv, srv_key) = issue_server_cert(
            &int,
            &int_key,
            &["mdm.lan".into()],
            47,
            &IssuerLinks::default(),
        )
        .unwrap();
        assert!(signed_by(&srv, &int));
        assert_eq!(KeyType::of_cert(&srv).unwrap(), Some(KeyType::Rsa4096));
        assert_eq!(
            public_key_of(&srv_key).unwrap(),
            inspect(&srv).unwrap().public_key_der
        );
        let issued = issue_device_cert(
            &int,
            &int_key,
            &device_csr(),
            "t",
            "d",
            30,
            &IssuerLinks::default(),
        )
        .unwrap();
        assert!(signed_by(&issued.der, &int));

        let (ec, ec_key) = new_root("EC Root", 20).unwrap();
        assert_eq!(KeyType::of_cert(&ec).unwrap(), Some(KeyType::EcdsaP384));
        let (srv, _) = issue_server_cert(
            &ec,
            &ec_key,
            &["mdm.lan".into()],
            47,
            &IssuerLinks::default(),
        )
        .unwrap();
        assert_eq!(KeyType::of_cert(&srv).unwrap(), Some(KeyType::EcdsaP384));

        let (old, old_key) = new_root_for("Old", Org::default(), KeyType::EcdsaP256, 20).unwrap();
        let next = next_root(&old, &old_key, 20).unwrap();
        assert_eq!(
            KeyType::of_cert(&next.cert).unwrap(),
            Some(KeyType::EcdsaP384)
        );
        check_next_root(&next.cert, Some(&next.cross), &old).unwrap();
        assert_eq!(KeyType::parse("rsa-4096"), Some(KeyType::Rsa4096));
        assert_eq!(
            KeyFamily::parse("ecdsa").unwrap().key_type(),
            KeyType::EcdsaP384
        );
    }
}
