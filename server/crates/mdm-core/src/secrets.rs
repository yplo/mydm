// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! High-entropy bearer secrets (enrollment tokens, interim device credentials).
//!
//! Secrets are 256 random bits, so a plain SHA-256 is enough for storage:
//! there is nothing to brute-force, unlike a human password.

use rand::RngCore;
use sha2::{Digest, Sha256};

/// A new random secret such as `mdmenr_3f1c…` (prefix + 64 hex chars).
pub fn generate_secret(prefix: &str) -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    format!("{prefix}_{}", hex::encode(bytes))
}

/// A shorter secret (128 bits, base64url) for places where length matters, such as tokens inside
/// an Android provisioning QR code: `<prefix>_<22 chars>`.
pub fn generate_short_secret(prefix: &str) -> String {
    let mut bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    format!("{prefix}_{}", crate::envelope::b64(&bytes))
}

/// Hash schemes for stored secrets. Each stored hash starts with its scheme
/// id (`s1$<hex>`), so the scheme can be rolled to a new version: new hashes
/// use [`CURRENT_HASH_SCHEME`], and lookups try every scheme still listed in
/// [`HASH_SCHEMES`] until old hashes have been replaced.
pub const HASH_SCHEMES: &[&str] = &["s1"];
pub const CURRENT_HASH_SCHEME: &str = "s1";

fn hash_with(scheme: &str, secret: &str) -> Option<String> {
    match scheme {
        "s1" => Some(format!("s1${}", sha256_hex(secret.as_bytes()))),
        _ => None,
    }
}

/// Hash of a secret under the current scheme, as stored in the database.
pub fn hash_secret(secret: &str) -> String {
    hash_with(CURRENT_HASH_SCHEME, secret).expect("current scheme is known")
}

/// Hashes of a secret under every supported scheme, for database lookups
/// (`WHERE hash = ANY($1)`) that must also find hashes made by an older scheme.
pub fn hash_secret_all(secret: &str) -> Vec<String> {
    HASH_SCHEMES
        .iter()
        .filter_map(|s| hash_with(s, secret))
        .collect()
}

/// Check a secret against a stored hash of any supported scheme.
pub fn verify_secret(secret: &str, stored: &str) -> bool {
    let Some((scheme, _)) = stored.split_once('$') else {
        return false;
    };
    hash_with(scheme, secret).is_some_and(|h| constant_time_eq(h.as_bytes(), stored.as_bytes()))
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Compare two byte strings without an early exit on the first difference.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_are_unique_and_prefixed() {
        let a = generate_secret("mdmenr");
        let b = generate_secret("mdmenr");
        assert_ne!(a, b);
        assert!(a.starts_with("mdmenr_"));
        assert_eq!(a.len(), "mdmenr_".len() + 64);
    }

    #[test]
    fn hash_is_stable() {
        assert_eq!(
            hash_secret("abc"),
            "s1$ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn verify_and_lookup_hashes() {
        let h = hash_secret("abc");
        assert!(verify_secret("abc", &h));
        assert!(!verify_secret("abd", &h));
        assert!(!verify_secret("abc", "zz$whatever"));
        assert!(!verify_secret("abc", "no-scheme"));
        assert!(hash_secret_all("abc").contains(&h));
    }

    #[test]
    fn ct_eq() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
    }
}
