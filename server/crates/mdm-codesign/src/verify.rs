// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Checking a signature with a certificate's public key (ECDSA P-256 or RSA, SHA-256).

use crate::{oids, Error};
use sha2::{Digest, Sha256};

/// Verify `sig` over `msg` with the key of `cert_der`. `alg` is the SignerInfo's signature
/// algorithm OID.
pub fn signature(cert_der: &[u8], alg: &str, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
    let bad = |m: String| Error::Malformed(m);
    let (_, c) = x509_parser::parse_x509_certificate(cert_der).map_err(|e| bad(e.to_string()))?;
    let spki = c.public_key();
    let key = spki.subject_public_key.data.as_ref();
    match alg {
        oids::ECDSA_SHA256 => {
            use p256::ecdsa::signature::Verifier as _;
            let vk =
                p256::ecdsa::VerifyingKey::from_sec1_bytes(key).map_err(|e| bad(e.to_string()))?;
            let s = p256::ecdsa::DerSignature::try_from(sig).map_err(|e| bad(e.to_string()))?;
            vk.verify(msg, &s)
                .map_err(|_| bad("bad ECDSA signature".into()))
        }
        oids::RSA_ENCRYPTION | "1.2.840.113549.1.1.11" => {
            use rsa::pkcs1::DecodeRsaPublicKey as _;
            let pk = rsa::RsaPublicKey::from_pkcs1_der(key).map_err(|e| bad(e.to_string()))?;
            pk.verify(
                rsa::Pkcs1v15Sign::new::<Sha256>(),
                &Sha256::digest(msg),
                sig,
            )
            .map_err(|_| bad("bad RSA signature".into()))
        }
        other => Err(bad(format!("unsupported signature algorithm {other}"))),
    }
}
