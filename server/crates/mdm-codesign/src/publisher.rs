// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Who signed a downloaded EXE or MSI, and whether a new version comes from the same company
//! (docs/design/app-lifecycle-and-internal-app-store.md, "Signer continuity").
//!
//! The file is untrusted. A signer is named only when the file's digest is the signed one and the
//! signature verifies with the key of the certificate that carries the name; everything else is
//! [`Publisher::Unverified`] with the reason. Not checked: that the certificate leads to a public
//! root, its dates, its revocation and the time stamp.

use crate::{cms, der, detect, msi, oids, pe, tsa, Error, Format};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::fs::File;
use std::path::Path;

/// What is known about a file's signer. Kept as JSON with the converted version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Publisher {
    /// The signature covers the file and verifies with this signer's certificate.
    Signed(SignedBy),
    /// The file carries no signature.
    Unsigned,
    /// It carries a signature that doesn't verify, or one MyDM can't check; or the file can't be
    /// read as a program or package.
    Unverified { reason: String },
    /// A state of a newer version.
    #[serde(other)]
    Unknown,
}

/// The signer, from the certificate its signature verifies with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedBy {
    /// The certificate's organization, or its common name where it has none.
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    /// The authority the certificate says it comes from (organization, else common name).
    pub issuer: String,
    /// SHA-256 of the certificate's public key (SubjectPublicKeyInfo).
    pub key_sha256: String,
    /// The certificate names itself as its issuer: nobody vouches for the name.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub self_signed: bool,
}

/// Longest name kept from a certificate, and longest reason.
const MAX_TEXT: usize = 200;
/// Signatures looked at in one file: the first and those nested in it.
const MAX_SIGNATURES: usize = 4;

impl Publisher {
    /// Read and check a file's signature. Reads the file in pieces, never whole; blocking.
    pub fn of_file(path: &Path) -> Publisher {
        match identify(path) {
            Ok(by) => Publisher::Signed(by),
            Err(Error::Unsigned) => Publisher::Unsigned,
            Err(Error::Verify(m)) => Publisher::unverified(&m),
            Err(e) => Publisher::unverified(&e.to_string()),
        }
    }

    pub fn unverified(reason: &str) -> Publisher {
        Publisher::Unverified {
            reason: clean(reason),
        }
    }

    /// Why this version must wait for an admin, given the signer of the last approved version
    /// (`version`). None when it is the same company, or when nothing certain is known about the
    /// earlier one: only a checked signature can be lost or change hands.
    pub fn changed_since(&self, before: &Publisher, version: &str) -> Option<String> {
        let Publisher::Signed(a) = before else {
            return None;
        };
        match self {
            Publisher::Signed(b) => a.changed_to(b, version),
            Publisher::Unsigned => Some(format!(
                "installer is no longer signed: approved version {version} was signed by {}",
                a.label()
            )),
            Publisher::Unverified { reason } => Some(format!(
                "installer's signature could not be verified ({reason}): approved version {version} was signed by {}",
                a.label()
            )),
            Publisher::Unknown => None,
        }
    }
}

impl SignedBy {
    fn label(&self) -> String {
        match &self.country {
            Some(c) => format!("{} ({c})", self.name),
            None => self.name.clone(),
        }
    }

    /// Same key: the same holder, whatever the certificate says now. Another key: a renewed
    /// certificate is one for the same company from the same authority.
    fn changed_to(&self, new: &SignedBy, version: &str) -> Option<String> {
        if self.key_sha256 == new.key_sha256 {
            return None;
        }
        let same_country = match (&self.country, &new.country) {
            (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
            _ => true,
        };
        if !same_name(&self.name, &new.name) || !same_country {
            return Some(format!(
                "installer is now signed by {} instead of {} (approved version {version})",
                new.label(),
                self.label()
            ));
        }
        if new.self_signed {
            return Some(format!(
                "installer is signed as {}, but with another certificate that names itself as its authority, so nobody vouches for the name (approved version {version})",
                new.label()
            ));
        }
        if !same_name(&self.issuer, &new.issuer) {
            return Some(format!(
                "installer is signed as {}, but the certificate comes from {} instead of {} (approved version {version}): check that it is the same company",
                new.label(),
                new.issuer,
                self.issuer
            ));
        }
        None
    }
}

/// Company names compared by their letters and digits, so `Example, Inc.` is `EXAMPLE INC`.
/// A name without any is never the same as another.
fn same_name(a: &str, b: &str) -> bool {
    let words = |s: &str| {
        s.to_lowercase()
            .split(|c: char| !c.is_alphanumeric())
            .filter(|w| !w.is_empty())
            .collect::<Vec<_>>()
            .join(" ")
    };
    let a = words(a);
    !a.is_empty() && a == words(b)
}

/// Text from an untrusted file as it may be shown and logged: one line, limited.
fn clean(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control() && !is_direction_mark(*c))
        .take(MAX_TEXT)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Marks that change the direction of the text after them, or are invisible.
fn is_direction_mark(c: char) -> bool {
    matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    fn from_oid(oid: &str) -> Result<Hash, Error> {
        match oid {
            oids::SHA256 => Ok(Hash::Sha256),
            oids::SHA384 => Ok(Hash::Sha384),
            oids::SHA512 => Ok(Hash::Sha512),
            oids::SHA1 => Err(bad("signed with SHA-1 only, which is no longer safe")),
            other => Err(bad(&format!("unsupported digest algorithm {other}"))),
        }
    }

    fn digest(self, b: &[u8]) -> Vec<u8> {
        match self {
            Hash::Sha256 => Sha256::digest(b).to_vec(),
            Hash::Sha384 => Sha384::digest(b).to_vec(),
            Hash::Sha512 => Sha512::digest(b).to_vec(),
        }
    }

    fn rsa_scheme(self) -> rsa::Pkcs1v15Sign {
        match self {
            Hash::Sha256 => rsa::Pkcs1v15Sign::new::<Sha256>(),
            Hash::Sha384 => rsa::Pkcs1v15Sign::new::<Sha384>(),
            Hash::Sha512 => rsa::Pkcs1v15Sign::new::<Sha512>(),
        }
    }
}

fn bad(m: &str) -> Error {
    Error::Verify(m.to_string())
}

/// The file, open for hashing.
enum Opened {
    Pe(File, pe::Layout),
    Msi {
        comp: cfb::CompoundFile<File>,
        len: u64,
        /// The `MsiDigitalSignatureEx` stream: the digest of the package's directory.
        directory: Option<Vec<u8>>,
    },
}

impl Opened {
    fn digest(&mut self, hash: Hash) -> Result<Vec<u8>, Error> {
        match hash {
            Hash::Sha256 => self.digest_with::<Sha256>(),
            Hash::Sha384 => self.digest_with::<Sha384>(),
            Hash::Sha512 => self.digest_with::<Sha512>(),
        }
    }

    fn digest_with<D: Digest>(&mut self) -> Result<Vec<u8>, Error> {
        let mut h = D::new();
        match self {
            Opened::Pe(f, l) => pe::hash_file(f, l, &mut h)?,
            Opened::Msi {
                comp,
                len,
                directory,
            } => {
                if let Some(signed) = directory {
                    let mut d = D::new();
                    msi::hash_directory(comp, &mut d)?;
                    if d.finalize().to_vec() != *signed {
                        return Err(bad(
                            "the package's directory was changed after it was signed",
                        ));
                    }
                    h.update(&signed[..]);
                }
                msi::hash_package(comp, &mut h, *len)?;
            }
        }
        Ok(h.finalize().to_vec())
    }
}

fn identify(path: &Path) -> Result<SignedBy, Error> {
    let format = detect(path)?;
    let mut f = File::open(path)?;
    let (mut file, sig) = match format {
        Format::Pe => {
            let l = pe::layout(&mut f)?;
            let sig = pe::read_signature(&mut f, &l)?;
            if !l.ends_with_signature() {
                return Err(bad(
                    "there is data after the signature that it doesn't cover",
                ));
            }
            (Opened::Pe(f, l), sig)
        }
        Format::Msi => {
            let len = f.metadata()?.len();
            let mut comp = msi::open(path)?;
            let sig = msi::read_signature(&mut comp)?;
            let directory = msi::directory_digest(&mut comp)?;
            (
                Opened::Msi {
                    comp,
                    len,
                    directory,
                },
                sig,
            )
        }
    };
    // The first signature that verifies names the signer. Files for old Windows carry a SHA-1
    // signature first and the SHA-256 one nested in it.
    let first = cms::parse(der::read(&sig)?.0.raw)?;
    let mut why = match verify(&first, &mut file) {
        Ok(by) => return Ok(by),
        Err(e) => e,
    };
    for raw in nested(&first)?.into_iter().take(MAX_SIGNATURES - 1) {
        match cms::parse(raw).and_then(|p| verify(&p, &mut file)) {
            Ok(by) => return Ok(by),
            Err(e) => why = e,
        }
    }
    Err(why)
}

/// The signatures nested in a signature's unsigned attributes.
fn nested<'a>(p: &cms::Parsed<'a>) -> Result<Vec<&'a [u8]>, Error> {
    let mut out = vec![];
    for a in p.unsigned_attrs.iter().copied() {
        let parts = der::children(der::one(a)?.content)?;
        if let [oid, values, ..] = parts.as_slice() {
            if der::oid_str(oid.content) == oids::NESTED_SIGNATURE {
                out.extend(der::children(values.content)?.into_iter().map(|v| v.raw));
            }
        }
    }
    Ok(out)
}

/// Check one signature over the file and name its signer.
fn verify(p: &cms::Parsed<'_>, file: &mut Opened) -> Result<SignedBy, Error> {
    if p.content_type != oids::SPC_INDIRECT_DATA {
        return Err(bad("not an Authenticode signature"));
    }
    // SpcIndirectDataContent { data, DigestInfo { algorithm, digest } }
    let content = der::one(p.content)?.content;
    let parts = der::children(content)?;
    let info = der::children(parts.get(1).ok_or_else(|| bad("no digest"))?.content)?;
    let [alg, signed, ..] = info.as_slice() else {
        return Err(bad("no digest"));
    };
    let hash = Hash::from_oid(&cms::alg_oid(alg.content)?)?;
    let by = Hash::from_oid(&p.digest_alg)?;
    // The signed attributes name this content, and the signature covers them.
    let attr = |oid: &str| -> Result<Option<Vec<u8>>, Error> {
        p.attr(oid)
            .map(|v| der::one(v).map(|e| e.content.to_vec()))
            .transpose()
    };
    if attr(oids::MESSAGE_DIGEST)? != Some(by.digest(content))
        || attr(oids::CONTENT_TYPE)?
            .map(|o| der::oid_str(&o))
            .as_deref()
            != Some(oids::SPC_INDIRECT_DATA)
    {
        return Err(bad("the signed attributes don't match the content"));
    }
    let cert = tsa::signer_cert(p).ok_or_else(|| bad("the signer's certificate is missing"))?;
    let (_, x) = x509_parser::parse_x509_certificate(cert)
        .map_err(|_| bad("the signer's certificate can't be read"))?;
    let signs_code = x
        .extended_key_usage()
        .ok()
        .flatten()
        .is_some_and(|u| u.value.code_signing);
    if !signs_code {
        return Err(bad("the signer's certificate isn't for signing programs"));
    }
    signature(&x, p, by)?;
    // Last, since it reads the whole file.
    if file.digest(hash)? != signed.content {
        return Err(bad("the file was changed after it was signed"));
    }
    Ok(signed_by(&x))
}

/// The signature value over the signed attributes, with the certificate's key.
fn signature(
    x: &x509_parser::certificate::X509Certificate<'_>,
    p: &cms::Parsed<'_>,
    digest: Hash,
) -> Result<(), Error> {
    let key = x.public_key().subject_public_key.data.as_ref();
    let unreadable = || bad("the signer's key can't be read");
    let wrong = || bad("the signature is not the signer's");
    match p.signature_alg.as_str() {
        alg @ (oids::RSA_ENCRYPTION | oids::SHA256_RSA | oids::SHA384_RSA | oids::SHA512_RSA) => {
            use rsa::pkcs1::DecodeRsaPublicKey as _;
            use rsa::traits::PublicKeyParts as _;
            let hash = match alg {
                oids::SHA256_RSA => Hash::Sha256,
                oids::SHA384_RSA => Hash::Sha384,
                oids::SHA512_RSA => Hash::Sha512,
                _ => digest,
            };
            let k = rsa::RsaPublicKey::from_pkcs1_der(key).map_err(|_| unreadable())?;
            if k.size() < 256 {
                return Err(bad("the signer's key is shorter than 2048 bits"));
            }
            k.verify(
                hash.rsa_scheme(),
                &hash.digest(&p.signed_attrs_set),
                p.signature,
            )
            .map_err(|_| wrong())
        }
        alg @ (oids::ECDSA_SHA256 | oids::ECDSA_SHA384 | oids::ECDSA_SHA512) => {
            use p256::ecdsa::signature::hazmat::PrehashVerifier as _;
            let hash = match alg {
                oids::ECDSA_SHA384 => Hash::Sha384,
                oids::ECDSA_SHA512 => Hash::Sha512,
                _ => Hash::Sha256,
            };
            let k = p256::ecdsa::VerifyingKey::from_sec1_bytes(key).map_err(|_| unreadable())?;
            let s = p256::ecdsa::Signature::from_der(p.signature).map_err(|_| wrong())?;
            k.verify_prehash(&hash.digest(&p.signed_attrs_set), &s)
                .map_err(|_| wrong())
        }
        other => Err(bad(&format!("unsupported signature algorithm {other}"))),
    }
}

fn signed_by(x: &x509_parser::certificate::X509Certificate<'_>) -> SignedBy {
    let name = |n: &x509_parser::x509::X509Name<'_>| {
        let mut texts = n
            .iter_organization()
            .chain(n.iter_common_name())
            .filter_map(text)
            .filter(|t| !t.is_empty());
        texts
            .next()
            .unwrap_or_else(|| "a signer without a name".into())
    };
    SignedBy {
        name: name(x.subject()),
        country: x
            .subject()
            .iter_country()
            .find_map(text)
            .filter(|c| !c.is_empty()),
        issuer: name(x.issuer()),
        key_sha256: crate::hex(&Sha256::digest(x.public_key().raw)),
        self_signed: x.subject().as_raw() == x.issuer().as_raw(),
    }
}

/// A name's value as text (UTF-8 and ASCII kinds, BMPString, TeletexString), cleaned.
fn text(a: &x509_parser::x509::AttributeTypeAndValue<'_>) -> Option<String> {
    if let Ok(s) = a.as_str() {
        return Some(clean(s));
    }
    let v = a.attr_value();
    match v.tag().0 {
        30 => {
            let units: Vec<u16> = v
                .data
                .as_chunks::<2>()
                .0
                .iter()
                .map(|b| u16::from_be_bytes(*b))
                .collect();
            Some(clean(&String::from_utf16_lossy(&units)))
        }
        20 => Some(clean(
            &v.data.iter().map(|b| *b as char).collect::<String>(),
        )),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn by(name: &str, country: &str, issuer: &str, key: &str) -> Publisher {
        Publisher::Signed(SignedBy {
            name: name.into(),
            country: (!country.is_empty()).then(|| country.into()),
            issuer: issuer.into(),
            key_sha256: key.into(),
            self_signed: false,
        })
    }

    #[test]
    fn a_renewed_certificate_is_the_same_company() {
        let old = by("Example, Inc.", "US", "DigiCert, Inc.", "k1");
        assert_eq!(old.changed_since(&old, "1.0"), None);
        // Another key, the name and the authority written a little differently.
        for new in [
            by("EXAMPLE INC", "us", "DigiCert Inc", "k2"),
            by("Example, Inc.", "", "DigiCert, Inc.", "k2"),
        ] {
            assert_eq!(new.changed_since(&old, "1.0"), None, "{new:?}");
        }
        // The same key under a new name: a company that renamed itself.
        let renamed = by("Sample Ltd", "GB", "Sectigo Limited", "k1");
        assert_eq!(renamed.changed_since(&old, "1.0"), None);
    }

    #[test]
    fn another_company_or_no_signature_waits() {
        let old = by("Example, Inc.", "US", "DigiCert, Inc.", "k1");
        let why = |new: Publisher| new.changed_since(&old, "1.0").unwrap();
        assert_eq!(
            why(by("Other GmbH", "DE", "DigiCert, Inc.", "k2")),
            "installer is now signed by Other GmbH (DE) instead of Example, Inc. (US) (approved version 1.0)"
        );
        assert!(why(by("Example, Inc.", "RU", "DigiCert, Inc.", "k2")).contains("(RU) instead of"));
        assert!(why(by("Example, Inc.", "US", "Other CA", "k2"))
            .contains("comes from Other CA instead of DigiCert, Inc."));
        assert!(why(Publisher::Unsigned).contains("no longer signed"));
        assert!(why(Publisher::unverified("broken")).contains("could not be verified (broken)"));
        // Names without a letter or digit are never the same.
        let dots = by("...", "", "CA", "k1");
        assert!(by("...", "", "CA", "k2")
            .changed_since(&dots, "1.0")
            .is_some());
        // A certificate someone made themselves in the same name.
        let own = |key: &str| {
            Publisher::Signed(SignedBy {
                name: "Example, Inc.".into(),
                country: Some("US".into()),
                issuer: "Example, Inc.".into(),
                key_sha256: key.into(),
                self_signed: true,
            })
        };
        assert!(own("k2")
            .changed_since(&own("k1"), "1.0")
            .unwrap()
            .contains("nobody vouches"));
        assert_eq!(own("k1").changed_since(&own("k1"), "1.0"), None);
    }

    #[test]
    fn nothing_certain_before_never_holds() {
        for before in [
            Publisher::Unsigned,
            Publisher::unverified("signed with SHA-1 only"),
            Publisher::Unknown,
        ] {
            for new in [
                by("Example, Inc.", "US", "CA", "k1"),
                Publisher::Unsigned,
                Publisher::unverified("broken"),
            ] {
                assert_eq!(new.changed_since(&before, "1.0"), None);
            }
        }
    }

    #[test]
    fn stored_form() {
        let p = by("Example, Inc.", "US", "CA", "k1");
        let v = serde_json::to_value(&p).unwrap();
        assert_eq!(
            v,
            serde_json::json!({"state": "signed", "name": "Example, Inc.", "country": "US",
                "issuer": "CA", "key_sha256": "k1"})
        );
        assert_eq!(serde_json::from_value::<Publisher>(v).unwrap(), p);
        assert_eq!(
            serde_json::to_value(Publisher::Unsigned).unwrap(),
            serde_json::json!({"state": "unsigned"})
        );
        // A state of a later version, with fields of its own.
        let later = serde_json::json!({"state": "signed_by_catalog", "catalog": "x"});
        assert_eq!(
            serde_json::from_value::<Publisher>(later).unwrap(),
            Publisher::Unknown
        );
    }

    #[test]
    fn text_from_files_is_one_clean_line() {
        assert_eq!(clean(" a\u{202e}b\n\u{0}c "), "abc");
        assert_eq!(clean(&"x".repeat(5000)).len(), MAX_TEXT);
    }
}
