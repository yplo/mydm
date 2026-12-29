// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! ML-DSA-65 (FIPS 204, NIST security level 3), the post-quantum half of MyDM's dual signatures
//! (docs/contracts/v1.md §29). Pure ML-DSA with an empty context string, deterministic signing.
//! A private key is kept as its 32-byte FIPS 204 seed (`ML-DSA.KeyGen_internal` input), so it is
//! stored, wrapped and rotated exactly like an Ed25519 seed.

use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, MlDsa65, Signature, VerifyingKey,
};

/// The algorithm name in key manifests and envelope signatures.
pub const ALG: &str = "ml-dsa-65";
/// Encoded sizes (FIPS 204, ML-DSA-65).
pub const PUBLIC_KEY_LEN: usize = 1952;
pub const SIGNATURE_LEN: usize = 3309;

/// An ML-DSA-65 key pair from its 32-byte seed. Boxed: the expanded key is tens of kilobytes, and
/// held by value it would sit in the future of every caller up to the request handler, which
/// together overflow a thread's stack.
pub struct MlDsaKey(Box<ExpandedSigningKey<MlDsa65>>);

impl MlDsaKey {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        MlDsaKey(Box::new(ExpandedSigningKey::<MlDsa65>::from_seed(
            &(*seed).into(),
        )))
    }

    /// The encoded public key (1952 bytes).
    pub fn public_key(&self) -> Vec<u8> {
        self.0.verifying_key().encode().to_vec()
    }

    /// Sign `msg` (deterministic ML-DSA.Sign, empty context). Encoded signature, 3309 bytes.
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.0
            .sign_deterministic(msg, &[])
            .expect("an empty context is always accepted")
            .encode()
            .to_vec()
    }
}

/// Check an ML-DSA-65 signature over `msg` (empty context). `false` for any malformed input.
pub fn verify(public_key: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(pk) = EncodedVerifyingKey::<MlDsa65>::try_from(public_key) else {
        return false;
    };
    let Ok(sig) = EncodedSignature::<MlDsa65>::try_from(sig) else {
        return false;
    };
    let Some(sig) = Signature::<MlDsa65>::decode(&sig) else {
        return false;
    };
    VerifyingKey::<MlDsa65>::decode(&pk).verify_with_context(msg, &[], &sig)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_and_refuse_tampering() {
        let k = MlDsaKey::from_seed(&[7u8; 32]);
        let pk = k.public_key();
        assert_eq!(pk.len(), PUBLIC_KEY_LEN);
        let sig = k.sign(b"envelope@1\npolicy\nkid\n{}");
        assert_eq!(sig.len(), SIGNATURE_LEN);
        assert!(verify(&pk, b"envelope@1\npolicy\nkid\n{}", &sig));
        assert!(!verify(&pk, b"envelope@1\npolicy\nkid\n{ }", &sig));
        let mut bad = sig.clone();
        bad[10] ^= 1;
        assert!(!verify(&pk, b"envelope@1\npolicy\nkid\n{}", &bad));
        assert!(!verify(&pk[..100], b"x", &sig));
        // Deterministic: the same seed and message give the same signature.
        assert_eq!(
            sig,
            MlDsaKey::from_seed(&[7u8; 32]).sign(b"envelope@1\npolicy\nkid\n{}")
        );
    }
}
