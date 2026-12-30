// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Offline signing keys (trust roots, release keys) and the key manifest signature, in the same
//! layout as `mydmctl keytool root-new` and `manifest-sign` (docs/contracts/v1.md §4 and §29), so a
//! key made in the browser works with the command line and the other way round.

use anyhow::{bail, Context, Result};
use ed25519_dalek::SigningKey;
use mdm_core::envelope::{Envelope, KeyManifest, KEY_MANIFEST_FORMAT, PRIMARY_ALG};
use mdm_core::keys::{signing_kid, KeyRole, PayloadType};
use rand::RngCore;
use serde::{Deserialize, Serialize};

fn ed25519_alg() -> String {
    PRIMARY_ALG.into()
}

/// A key file as `keytool root-new` writes it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct KeyFile {
    pub kid: String,
    /// `ed25519` or `ml-dsa-65`.
    #[serde(default = "ed25519_alg")]
    pub alg: String,
    pub public_key: String,
    /// The 32-byte seed, base64url. Secret.
    pub seed: String,
}

impl KeyFile {
    /// The public half as the server takes it (`POST /key-manifests/trust-roots`,
    /// `/key-manifests/offline-keys`).
    pub fn public(&self) -> serde_json::Value {
        serde_json::json!({"kid": self.kid, "algorithm": self.alg, "public_key": self.public_key})
    }

    /// Checks that the key ID and public key are the ones of the seed; returns the key's role.
    pub(crate) fn check(&self) -> Result<KeyRole> {
        let mut parts = self.kid.split('-');
        let role = match parts.next() {
            Some("trust_root") => KeyRole::TrustRoot,
            Some("release") => KeyRole::Release,
            _ => bail!("{} is neither a trust root nor a release key", self.kid),
        };
        let version = parts
            .next()
            .and_then(|v| v.parse().ok())
            .with_context(|| format!("no version in the key ID {}", self.kid))?;
        let made = from_seed(role, version, &self.alg, &self.seed()?)?;
        if made.kid != self.kid || made.public_key != self.public_key {
            bail!("key file {} is inconsistent", self.kid);
        }
        Ok(role)
    }

    fn seed(&self) -> Result<[u8; 32]> {
        crate::unb64(&self.seed)
            .and_then(|b| b.try_into().ok())
            .with_context(|| format!("bad seed in the key file of {}", self.kid))
    }
}

/// A new offline key from a fresh random seed.
pub fn new_key(role: KeyRole, version: i32, alg: &str) -> Result<KeyFile> {
    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    from_seed(role, version, alg, &seed)
}

/// The key file of a given seed (tests, and [`new_key`]).
pub fn from_seed(role: KeyRole, version: i32, alg: &str, seed: &[u8; 32]) -> Result<KeyFile> {
    let pk = match alg {
        a if a == mdm_core::pq::ALG => mdm_core::pq::MlDsaKey::from_seed(seed).public_key(),
        a if a == PRIMARY_ALG => SigningKey::from_bytes(seed)
            .verifying_key()
            .as_bytes()
            .to_vec(),
        other => bail!("algorithm {other}: use ed25519 or ml-dsa-65"),
    };
    Ok(KeyFile {
        kid: signing_kid(role, version, &pk),
        alg: alg.into(),
        public_key: crate::b64(&pk),
        seed: crate::b64(seed),
    })
}

/// Reads a draft from `GET /api/v1/key-manifests/draft` with the checks `manifest-sign` makes.
pub fn read_draft(json: &str) -> Result<KeyManifest> {
    let m: KeyManifest = serde_json::from_str(json).context("not a key manifest draft")?;
    if m.format != KEY_MANIFEST_FORMAT {
        bail!("unsupported manifest format {}", m.format);
    }
    if m.keys.iter().any(|k| k.role == KeyRole::TrustRoot) {
        bail!("the draft lists a trust root among signing keys");
    }
    Ok(m)
}

/// Signs a key manifest with the trust roots given: the Ed25519 root makes the signature every
/// agent checks, ML-DSA-65 roots add theirs (dual signing, §29). Every root must be listed in
/// the manifest, so the browser can't sign a manifest that swaps the root out.
pub fn sign_manifest(m: &KeyManifest, roots: &[KeyFile]) -> Result<Envelope> {
    for r in roots {
        if !m.trust_roots.iter().any(|t| t.kid == r.kid) {
            bail!("the draft doesn't list the trust root {}", r.kid);
        }
    }
    // It would let someone else release agent versions: only `mydmctl keytool manifest-sign`,
    // where the person names the key, signs that.
    if m.keys.iter().any(|k| k.role == KeyRole::Publisher) {
        bail!("the draft lists a publisher key; sign it with mydmctl keytool manifest-sign");
    }
    let primary = roots
        .iter()
        .find(|f| f.alg == PRIMARY_ALG)
        .context("an Ed25519 trust root is needed")?;
    let sk = SigningKey::from_bytes(&primary.seed()?);
    if crate::b64(sk.verifying_key().as_bytes()) != primary.public_key {
        bail!("key file {} is inconsistent", primary.kid);
    }
    let mut env = Envelope::sign(PayloadType::KeyManifest, &primary.kid, &sk, m)?;
    for f in roots.iter().filter(|f| f.alg == mdm_core::pq::ALG) {
        let k = mdm_core::pq::MlDsaKey::from_seed(&f.seed()?);
        if crate::b64(&k.public_key()) != f.public_key {
            bail!("key file {} is inconsistent", f.kid);
        }
        env.add_mldsa(&f.kid, &k)?;
    }
    Ok(env)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mdm_core::envelope::{RootKey, TrustStore};
    use mdm_core::keys::KeyStatus;

    #[test]
    fn keys_match_keytool_layout() {
        let k = from_seed(KeyRole::TrustRoot, 1, PRIMARY_ALG, &[7; 32]).unwrap();
        assert!(k.kid.starts_with("trust_root-1-"));
        let back: KeyFile = serde_json::from_str(&serde_json::to_string(&k).unwrap()).unwrap();
        assert_eq!(back, k);
        // Files from before dual signing have no `alg`.
        let old: KeyFile = serde_json::from_value(serde_json::json!({
            "kid": k.kid, "public_key": k.public_key, "seed": k.seed}))
        .unwrap();
        assert_eq!(old.alg, PRIMARY_ALG);
        assert!(from_seed(KeyRole::TrustRoot, 1, "rsa", &[7; 32]).is_err());
        assert_ne!(
            new_key(KeyRole::TrustRoot, 1, PRIMARY_ALG).unwrap().seed,
            k.seed
        );
    }

    #[test]
    fn signed_manifest_verifies_with_the_trust_store() {
        let root = from_seed(KeyRole::TrustRoot, 1, PRIMARY_ALG, &[1; 32]).unwrap();
        let r = RootKey {
            kid: root.kid.clone(),
            alg: PRIMARY_ALG.into(),
            public_key: root.public_key.clone(),
            status: KeyStatus::Active,
        };
        let m = KeyManifest {
            format: KEY_MANIFEST_FORMAT.into(),
            tenant_id: mdm_core::DEFAULT_TENANT_ID,
            version: 1,
            issued_at: chrono::Utc::now(),
            trust_roots: vec![r.clone()],
            keys: vec![],
            revoked: vec![],
            require_algs: vec![],
        };
        let env = sign_manifest(&m, std::slice::from_ref(&root)).unwrap();
        let mut store = TrustStore::new(mdm_core::DEFAULT_TENANT_ID, vec![r]);
        assert!(store
            .accept_manifest(&env)
            .expect("the trust store accepts it"));
        // A root the manifest doesn't list can't sign it.
        let other = from_seed(KeyRole::TrustRoot, 2, PRIMARY_ALG, &[2; 32]).unwrap();
        assert!(sign_manifest(&m, &[other]).is_err());
        // The draft check refuses another format.
        let mut bad = serde_json::to_value(&m).unwrap();
        bad["format"] = "key_manifest@9".into();
        assert!(read_draft(&bad.to_string()).is_err());
        assert!(read_draft(&serde_json::to_string(&m).unwrap()).is_ok());
    }
}
