// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! XML signatures as SAML uses them, and nothing more (
//! docs/design/identity-sso-and-sign-in-security.md, "SAML 2.0"): an enveloped signature that is a direct child of the element it signs,
//! with exactly one reference to that element's `ID`, the transforms enveloped-signature and
//! exclusive canonicalization, a SHA-256 or SHA-512 digest and an RSA (SHA-256, SHA-512) or ECDSA
//! P-256 (SHA-256) signature checked only against the identity provider's configured certificates.
//! `KeyInfo` in the message is never used to pick or trust a key.

use crate::c14n::{canonicalize, EXC_C14N};
use crate::xml::Element;
use crate::Error;
use base64::Engine;
use sha2::{Digest, Sha256, Sha512};

pub const NS_DS: &str = "http://www.w3.org/2000/09/xmldsig#";
pub const ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
pub const RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
pub const RSA_SHA512: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512";
pub const ECDSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
pub const DIGEST_SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
pub const DIGEST_SHA512: &str = "http://www.w3.org/2001/04/xmlenc#sha512";

/// A public key from an identity provider's signing certificate.
#[derive(Clone)]
pub enum PublicKey {
    Rsa(rsa::RsaPublicKey),
    P256(p256::ecdsa::VerifyingKey),
}

/// An identity provider signing certificate, parsed.
#[derive(Clone)]
pub struct Certificate {
    pub der: Vec<u8>,
    pub key: PublicKey,
    /// SHA-256 of the DER certificate, hex (what the console shows).
    pub sha256: String,
    pub subject: String,
    pub not_after: chrono::DateTime<chrono::Utc>,
}

impl std::fmt::Debug for Certificate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Certificate")
            .field("sha256", &self.sha256)
            .field("subject", &self.subject)
            .finish()
    }
}

impl Certificate {
    /// Parse a DER certificate. Only RSA (2048 bits or more) and P-256 keys are accepted. Validity
    /// dates aren't enforced (identity providers commonly sign with long-expired self-signed
    /// certificates; trust comes from the admin configuring this exact certificate).
    pub fn from_der(der: &[u8]) -> Result<Self, Error> {
        use rsa::traits::PublicKeyParts;
        use x509_parser::public_key::PublicKey as Pk;
        let (_, cert) = x509_parser::parse_x509_certificate(der)
            .map_err(|e| Error::Config(format!("certificate: {e}")))?;
        let spki = cert.public_key();
        let key = match spki
            .parsed()
            .map_err(|e| Error::Config(format!("certificate key: {e}")))?
        {
            Pk::RSA(k) => {
                let n = rsa::BigUint::from_bytes_be(k.modulus);
                let e = rsa::BigUint::from_bytes_be(k.exponent);
                let key = rsa::RsaPublicKey::new(n, e)
                    .map_err(|e| Error::Config(format!("RSA key: {e}")))?;
                if key.size() < 256 {
                    return Err(Error::Config("RSA keys under 2048 bits are refused".into()));
                }
                PublicKey::Rsa(key)
            }
            Pk::EC(p) => PublicKey::P256(
                p256::ecdsa::VerifyingKey::from_sec1_bytes(p.data()).map_err(|_| {
                    Error::Config("only P-256 elliptic curve keys are supported".into())
                })?,
            ),
            _ => return Err(Error::Config("unsupported certificate key type".into())),
        };
        let not_after = chrono::DateTime::from_timestamp(cert.validity().not_after.timestamp(), 0)
            .unwrap_or_default();
        Ok(Certificate {
            der: der.to_vec(),
            key,
            sha256: hex(&Sha256::digest(der)),
            subject: cert.subject().to_string(),
            not_after,
        })
    }

    /// Parse base64 DER (as in metadata), whitespace allowed.
    pub fn from_base64(b64: &str) -> Result<Self, Error> {
        Self::from_der(&b64_decode(b64)?)
    }

    /// Parse a PEM certificate or bare base64 DER.
    pub fn from_pem_or_base64(text: &str) -> Result<Self, Error> {
        let body: String = text
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect::<Vec<_>>()
            .join("");
        Self::from_base64(&body)
    }

    pub fn base64(&self) -> String {
        base64::engine::general_purpose::STANDARD.encode(&self.der)
    }

    fn verify(&self, alg: &str, data: &[u8], sig: &[u8]) -> bool {
        match (&self.key, alg) {
            (PublicKey::Rsa(k), RSA_SHA256) => k
                .verify(
                    rsa::Pkcs1v15Sign::new::<Sha256>(),
                    &Sha256::digest(data),
                    sig,
                )
                .is_ok(),
            (PublicKey::Rsa(k), RSA_SHA512) => k
                .verify(
                    rsa::Pkcs1v15Sign::new::<Sha512>(),
                    &Sha512::digest(data),
                    sig,
                )
                .is_ok(),
            (PublicKey::P256(k), ECDSA_SHA256) => {
                use p256::ecdsa::signature::Verifier;
                // XML Signature carries ECDSA as r || s, not DER.
                match p256::ecdsa::Signature::from_slice(sig) {
                    Ok(s) => k.verify(data, &s).is_ok(),
                    Err(_) => false,
                }
            }
            _ => false,
        }
    }
}

pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub(crate) fn b64_decode(s: &str) -> Result<Vec<u8>, Error> {
    let clean: String = s.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    base64::engine::general_purpose::STANDARD
        .decode(clean)
        .map_err(|_| Error::Invalid("bad base64".into()))
}

fn inclusive_prefixes(transform: &Element) -> Result<Vec<String>, Error> {
    let mut out = Vec::new();
    let mut seen = false;
    for c in transform.elements() {
        if c.is(EXC_C14N, "InclusiveNamespaces") && !seen {
            seen = true;
            out = c
                .attr("PrefixList")
                .unwrap_or("")
                .split_ascii_whitespace()
                .map(str::to_string)
                .collect();
        } else {
            return Err(Error::Signature(
                "unexpected canonicalization parameter".into(),
            ));
        }
    }
    Ok(out)
}

/// Check the enveloped signature `sig` (a direct child of `target`) over `target` against `certs`.
/// Returns the fingerprint of the certificate that verified it.
pub fn verify_enveloped(
    target: &Element,
    sig: &Element,
    certs: &[Certificate],
) -> Result<String, Error> {
    let bad = |m: &str| Error::Signature(m.to_string());
    if !target.elements().any(|c| std::ptr::eq(c, sig)) || !sig.is(NS_DS, "Signature") {
        return Err(bad("signature isn't a direct child of the signed element"));
    }
    let id = target
        .attr("ID")
        .ok_or_else(|| bad("signed element has no ID"))?;
    for c in sig.elements() {
        if !(c.is(NS_DS, "SignedInfo") || c.is(NS_DS, "SignatureValue") || c.is(NS_DS, "KeyInfo")) {
            return Err(bad("unexpected element in Signature"));
        }
    }
    let si = sig
        .child(NS_DS, "SignedInfo")?
        .ok_or_else(|| bad("no SignedInfo"))?;
    let mut cm = None;
    let mut sm = None;
    let mut refs = Vec::new();
    for c in si.elements() {
        if c.is(NS_DS, "CanonicalizationMethod") && cm.is_none() {
            cm = Some(c);
        } else if c.is(NS_DS, "SignatureMethod") && sm.is_none() {
            sm = Some(c);
        } else if c.is(NS_DS, "Reference") {
            refs.push(c);
        } else {
            return Err(bad("unexpected element in SignedInfo"));
        }
    }
    let cm = cm.ok_or_else(|| bad("no CanonicalizationMethod"))?;
    if cm.attr("Algorithm") != Some(EXC_C14N) {
        return Err(bad(
            "only exclusive canonicalization without comments is accepted",
        ));
    }
    let si_incl = inclusive_prefixes(cm)?;
    let alg = sm
        .and_then(|m| m.attr("Algorithm"))
        .ok_or_else(|| bad("no SignatureMethod"))?;
    if ![RSA_SHA256, RSA_SHA512, ECDSA_SHA256].contains(&alg) {
        return Err(bad(
            "signature algorithm not accepted (SHA-1 and others are refused)",
        ));
    }
    let [reference] = refs.as_slice() else {
        return Err(bad("exactly one Reference is required"));
    };
    if reference.attr("URI") != Some(&format!("#{id}")) {
        return Err(bad("the Reference doesn't point at the signed element"));
    }
    // Transforms: enveloped-signature, then exclusive canonicalization.
    let transforms = reference
        .child(NS_DS, "Transforms")?
        .ok_or_else(|| bad("no Transforms"))?;
    let ts: Vec<&Element> = transforms.elements().collect();
    let [t1, t2] = ts.as_slice() else {
        return Err(bad(
            "expected the enveloped and exclusive canonicalization transforms",
        ));
    };
    if !t1.is(NS_DS, "Transform")
        || t1.attr("Algorithm") != Some(ENVELOPED)
        || t1.elements().next().is_some()
        || !t2.is(NS_DS, "Transform")
        || t2.attr("Algorithm") != Some(EXC_C14N)
    {
        return Err(bad(
            "expected the enveloped and exclusive canonicalization transforms",
        ));
    }
    let incl = inclusive_prefixes(t2)?;
    let dm = reference
        .child(NS_DS, "DigestMethod")?
        .and_then(|d| d.attr("Algorithm"))
        .ok_or_else(|| bad("no DigestMethod"))?;
    let want = b64_decode(
        &reference
            .child(NS_DS, "DigestValue")?
            .ok_or_else(|| bad("no DigestValue"))?
            .text(),
    )?;
    for c in reference.elements() {
        if !(c.is(NS_DS, "Transforms") || c.is(NS_DS, "DigestMethod") || c.is(NS_DS, "DigestValue"))
        {
            return Err(bad("unexpected element in Reference"));
        }
    }
    let canon = canonicalize(target, &incl, Some(sig));
    let got: Vec<u8> = match dm {
        DIGEST_SHA256 => Sha256::digest(canon.as_bytes()).to_vec(),
        DIGEST_SHA512 => Sha512::digest(canon.as_bytes()).to_vec(),
        _ => return Err(bad("digest algorithm not accepted")),
    };
    if got != want {
        return Err(bad("digest doesn't match: the signed content was changed"));
    }
    let value = b64_decode(
        &sig.child(NS_DS, "SignatureValue")?
            .ok_or_else(|| bad("no SignatureValue"))?
            .text(),
    )?;
    let signed_info = canonicalize(si, &si_incl, None);
    for c in certs {
        if c.verify(alg, signed_info.as_bytes(), &value) {
            return Ok(c.sha256.clone());
        }
    }
    Err(bad(
        "signature doesn't verify with the identity provider's certificates",
    ))
}
