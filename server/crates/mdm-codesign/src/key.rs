// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! A signer: its certificate, the chain sent with it, and its private key (ECDSA P-256 or RSA).

use crate::{der, Error};

/// Private key of a code-signing or time-stamping certificate.
pub enum SignKey {
    P256(p256::ecdsa::SigningKey),
    /// `ring`, not the `rsa` crate: its signing time doesn't depend on the key
    /// (RUSTSEC-2023-0071), and the time-stamping address answers strangers.
    Rsa(Box<ring::rsa::KeyPair>),
}

impl SignKey {
    /// From PKCS#8 DER (what `mdm-pki` and rcgen produce).
    pub fn from_pkcs8_der(der: &[u8]) -> Result<SignKey, Error> {
        use p256::pkcs8::DecodePrivateKey as _;
        if let Ok(k) = p256::ecdsa::SigningKey::from_pkcs8_der(der) {
            return Ok(SignKey::P256(k));
        }
        if let Ok(k) = ring::rsa::KeyPair::from_pkcs8(der) {
            return Ok(SignKey::Rsa(Box::new(k)));
        }
        Err(Error::Key(
            "the key is neither ECDSA P-256 nor RSA (PKCS#8)".into(),
        ))
    }

    /// SHA-256 and sign. ECDSA signatures are DER `Ecdsa-Sig-Value`, as CMS wants them.
    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, Error> {
        match self {
            SignKey::P256(k) => {
                use p256::ecdsa::signature::Signer as _;
                let sig: p256::ecdsa::DerSignature = k.sign(msg);
                Ok(sig.as_bytes().to_vec())
            }
            SignKey::Rsa(k) => {
                let mut sig = vec![0; k.public().modulus_len()];
                let rng = ring::rand::SystemRandom::new();
                k.sign(&ring::signature::RSA_PKCS1_SHA256, &rng, msg, &mut sig)
                    .map_err(|_| Error::Key("signing with the RSA key failed".into()))?;
                Ok(sig)
            }
        }
    }

    /// The SignerInfo `signatureAlgorithm`: ecdsa-with-SHA256, or rsaEncryption as Authenticode
    /// writes it (Windows takes the digest from `digestAlgorithm`).
    pub fn algorithm(&self) -> Vec<u8> {
        match self {
            SignKey::P256(_) => der::seq(&[&der::oid(crate::oids::ECDSA_SHA256)]),
            SignKey::Rsa(_) => der::alg_null(crate::oids::RSA_ENCRYPTION),
        }
    }
}

/// Who signs: the certificate (DER), the certificates sent with it (issuing CA first; the root
/// may be left out), and the key.
pub struct Signer {
    pub cert: Vec<u8>,
    pub chain: Vec<Vec<u8>>,
    pub key: SignKey,
}

impl Signer {
    pub fn new(cert: Vec<u8>, chain: Vec<Vec<u8>>, key_pkcs8: &[u8]) -> Result<Signer, Error> {
        let key = SignKey::from_pkcs8_der(key_pkcs8)?;
        let s = Signer { cert, chain, key };
        s.issuer_and_serial()?; // parses
        Ok(s)
    }

    /// `IssuerAndSerialNumber` of the signer's certificate.
    pub fn issuer_and_serial(&self) -> Result<Vec<u8>, Error> {
        let (_, c) = x509_parser::parse_x509_certificate(&self.cert)
            .map_err(|e| Error::Key(format!("signer certificate: {e}")))?;
        Ok(der::seq(&[
            c.tbs_certificate.issuer.as_raw(),
            &der::tlv(0x02, c.tbs_certificate.raw_serial()),
        ]))
    }

    /// The signer's common name, for messages.
    pub fn subject_cn(&self) -> String {
        x509_parser::parse_x509_certificate(&self.cert)
            .ok()
            .and_then(|(_, c)| {
                c.subject()
                    .iter_common_name()
                    .next()
                    .and_then(|n| n.as_str().ok().map(str::to_string))
            })
            .unwrap_or_default()
    }

    /// `[0] IMPLICIT CertificateSet`: the signer, then its chain.
    pub(crate) fn certificates(&self) -> Vec<u8> {
        let mut all = vec![self.cert.clone()];
        all.extend(self.chain.iter().cloned());
        der::ctx(0, &all.concat())
    }
}
