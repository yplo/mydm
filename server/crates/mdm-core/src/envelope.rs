// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Signed envelope `envelope@1` and key manifest `key_manifest@1`
//! (docs/contracts/v1.md §3–4; PLAN.md, "Key inventory and rotation").
//!
//! The payload travels as the exact canonical bytes that were signed, so a
//! verifier checks those bytes and then parses them with must-ignore rules:
//! a field added later never breaks verification on an older agent.

use crate::canonical::{to_canonical, CanonicalError};
use crate::keys::{KeyRole, KeyStatus, PayloadType};
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::collections::BTreeSet;
use uuid::Uuid;

pub const ENVELOPE_FORMAT: &str = "envelope@1";
pub const KEY_MANIFEST_FORMAT: &str = "key_manifest@1";
/// Allowed skew before a key's `valid_from` (announced `next` keys on a fast clock).
pub const VALID_FROM_SKEW_HOURS: i64 = 24;

/// base64url without padding, as every binary value in the contract.
pub fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decode base64url, padded or not.
pub fn unb64(s: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(s.trim_end_matches('='))
        .or_else(|_| URL_SAFE.decode(s))
        .ok()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    pub format: String,
    #[serde(rename = "type")]
    pub payload_type: PayloadType,
    pub kid: String,
    pub payload: String,
    pub sig: String,
    /// Further signatures over the same payload by keys of other algorithms (dual signing with
    /// ML-DSA-65, docs/contracts/v1.md §29). Additive: verifiers that don't know it ignore it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sigs: Vec<ExtraSig>,
}

/// One additional signature: algorithm, key and signature, over
/// `"envelope@1\n" + type + "\n" + kid + "\n" + payload` with this signature's own `kid`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtraSig {
    pub alg: String,
    pub kid: String,
    pub sig: String,
}

/// The algorithm of the primary signature (`kid` / `sig`), the one every agent checks.
pub const PRIMARY_ALG: &str = "ed25519";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VerifyError {
    #[error("unsupported envelope format `{0}`")]
    UnsupportedFormat(String),
    #[error("unknown key `{0}`")]
    UnknownKey(String),
    #[error("key `{0}` is revoked")]
    Revoked(String),
    #[error("key `{0}` is not valid now")]
    KeyNotValid(String),
    #[error("key `{kid}` may not sign {payload:?}")]
    WrongRole { kid: String, payload: PayloadType },
    #[error("bad encoding: {0}")]
    Encoding(&'static str),
    #[error("signature does not verify")]
    BadSignature,
    #[error("payload is not valid JSON for its type: {0}")]
    Payload(String),
    #[error("manifest is for another tenant")]
    WrongTenant,
    #[error("manifest version {got} is not newer than held version {held}")]
    Downgrade { held: i64, got: i64 },
    #[error("manifest version {0} already held with different content")]
    Conflict(i64),
    #[error("key `{0}` has an algorithm that can't sign here")]
    UnsupportedAlgorithm(String),
    #[error("no valid {0} signature, which the key manifest requires")]
    MissingSignature(String),
}

fn signed_message(payload_type: PayloadType, kid: &str, payload: &[u8]) -> Vec<u8> {
    let t = serde_json::to_value(payload_type)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default();
    let mut m = Vec::with_capacity(payload.len() + 64);
    m.extend_from_slice(ENVELOPE_FORMAT.as_bytes());
    m.push(b'\n');
    m.extend_from_slice(t.as_bytes());
    m.push(b'\n');
    m.extend_from_slice(kid.as_bytes());
    m.push(b'\n');
    m.extend_from_slice(payload);
    m
}

impl Envelope {
    /// Sign already-canonical payload bytes.
    pub fn sign_bytes(
        payload_type: PayloadType,
        kid: &str,
        key: &SigningKey,
        payload: &[u8],
    ) -> Self {
        let sig = key.sign(&signed_message(payload_type, kid, payload));
        Envelope {
            format: ENVELOPE_FORMAT.into(),
            payload_type,
            kid: kid.into(),
            payload: b64(payload),
            sig: b64(&sig.to_bytes()),
            sigs: vec![],
        }
    }

    /// Add an ML-DSA-65 signature by `kid` over the same payload (dual signing, §29).
    pub fn add_mldsa(&mut self, kid: &str, key: &crate::pq::MlDsaKey) -> Result<(), VerifyError> {
        let payload = self.payload_bytes()?;
        let sig = key.sign(&signed_message(self.payload_type, kid, &payload));
        self.sigs.push(ExtraSig {
            alg: crate::pq::ALG.into(),
            kid: kid.into(),
            sig: b64(&sig),
        });
        Ok(())
    }

    /// Whether the extra signature of `kid` verifies with `public_key_b64` (ML-DSA-65): the
    /// signer's own check of what it just made.
    pub fn check_mldsa(&self, kid: &str, public_key_b64: &str) -> bool {
        let (Ok(payload), Some(pk)) = (self.payload_bytes(), unb64(public_key_b64)) else {
            return false;
        };
        self.sigs.iter().any(|x| {
            x.kid == kid
                && x.alg == crate::pq::ALG
                && unb64(&x.sig).is_some_and(|sig| {
                    crate::pq::verify(&pk, &signed_message(self.payload_type, kid, &payload), &sig)
                })
        })
    }

    /// Check the extra signatures (dual signing, §29). `key` finds a signing key by kid and
    /// returns its algorithm and public key once its status, role and dates were checked (an
    /// unusable key gives the error to report). Every extra signature of a known algorithm from a
    /// known key must verify; unknown algorithms and keys are skipped (must-ignore). Each
    /// algorithm in `required` needs at least one valid signature.
    fn verify_extra<'a>(
        &self,
        payload: &[u8],
        required: &[String],
        key: impl Fn(&str) -> Option<Result<(&'a str, &'a str), VerifyError>>,
    ) -> Result<(), VerifyError> {
        let mut ok: BTreeSet<&str> = BTreeSet::new();
        for x in &self.sigs {
            if x.alg != crate::pq::ALG {
                continue;
            }
            let (alg, pk) = match key(&x.kid) {
                None => continue,
                Some(r) => r?,
            };
            if alg != x.alg {
                return Err(VerifyError::UnsupportedAlgorithm(x.kid.clone()));
            }
            let pk = unb64(pk).ok_or(VerifyError::Encoding("public_key"))?;
            let sig = unb64(&x.sig).ok_or(VerifyError::Encoding("sigs"))?;
            if !crate::pq::verify(
                &pk,
                &signed_message(self.payload_type, &x.kid, payload),
                &sig,
            ) {
                return Err(VerifyError::BadSignature);
            }
            ok.insert(crate::pq::ALG);
        }
        for r in required {
            if r != PRIMARY_ALG && !ok.contains(r.as_str()) {
                return Err(VerifyError::MissingSignature(r.clone()));
            }
        }
        Ok(())
    }

    /// Canonicalise `payload` (RFC 8785) and sign it.
    pub fn sign<T: Serialize>(
        payload_type: PayloadType,
        kid: &str,
        key: &SigningKey,
        payload: &T,
    ) -> Result<Self, CanonicalError> {
        Ok(Self::sign_bytes(
            payload_type,
            kid,
            key,
            &to_canonical(payload)?,
        ))
    }

    /// The raw payload bytes (unverified).
    pub fn payload_bytes(&self) -> Result<Vec<u8>, VerifyError> {
        unb64(&self.payload).ok_or(VerifyError::Encoding("payload"))
    }

    /// SHA-256 hex of the payload bytes, as referenced from group manifests.
    pub fn payload_sha256(&self) -> Result<String, VerifyError> {
        Ok(crate::secrets::sha256_hex(&self.payload_bytes()?))
    }

    /// Check format and signature with a given public key, ignoring roles and
    /// dates. Returns the payload bytes. [`TrustStore::verify`] adds the rest.
    pub fn verify_with(&self, public_key: &VerifyingKey) -> Result<Vec<u8>, VerifyError> {
        if self.format != ENVELOPE_FORMAT {
            return Err(VerifyError::UnsupportedFormat(self.format.clone()));
        }
        let payload = self.payload_bytes()?;
        let sig: [u8; 64] = unb64(&self.sig)
            .and_then(|s| s.try_into().ok())
            .ok_or(VerifyError::Encoding("sig"))?;
        public_key
            .verify_strict(
                &signed_message(self.payload_type, &self.kid, &payload),
                &Signature::from_bytes(&sig),
            )
            .map_err(|_| VerifyError::BadSignature)?;
        Ok(payload)
    }
}

/// Parse a verified payload with must-ignore rules.
pub fn parse_payload<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, VerifyError> {
    serde_json::from_slice(bytes).map_err(|e| VerifyError::Payload(e.to_string()))
}

pub fn verifying_key(public_key_b64: &str) -> Result<VerifyingKey, VerifyError> {
    let bytes: [u8; 32] = unb64(public_key_b64)
        .and_then(|b| b.try_into().ok())
        .ok_or(VerifyError::Encoding("public_key"))?;
    VerifyingKey::from_bytes(&bytes).map_err(|_| VerifyError::Encoding("public_key"))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootKey {
    pub kid: String,
    #[serde(default = "ed25519")]
    pub alg: String,
    pub public_key: String,
    #[serde(default = "active")]
    pub status: KeyStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestKey {
    pub kid: String,
    pub role: KeyRole,
    #[serde(default = "ed25519")]
    pub alg: String,
    pub public_key: String,
    pub status: KeyStatus,
    pub valid_from: DateTime<Utc>,
    pub valid_until: DateTime<Utc>,
}

fn ed25519() -> String {
    "ed25519".into()
}
fn active() -> KeyStatus {
    KeyStatus::Active
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyManifest {
    pub format: String,
    pub tenant_id: Uuid,
    pub version: i64,
    pub issued_at: DateTime<Utc>,
    pub trust_roots: Vec<RootKey>,
    pub keys: Vec<ManifestKey>,
    #[serde(default)]
    pub revoked: Vec<String>,
    /// Algorithms every signed payload must carry a valid signature of, besides Ed25519 (dual
    /// signing, §29), e.g. `["ml-dsa-65"]`. Absent or empty: extra signatures are checked when
    /// present but not required. Set it once every agent verifies ML-DSA.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub require_algs: Vec<String>,
}

/// What a device (or the server, checking its own output) trusts: roots
/// from enrollment plus the newest accepted key manifest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustStore {
    pub tenant_id: Uuid,
    pub roots: Vec<RootKey>,
    #[serde(default)]
    pub manifest: Option<KeyManifest>,
    /// SHA-256 of the held manifest's payload bytes, to spot same-version conflicts.
    #[serde(default)]
    pub manifest_sha256: Option<String>,
}

impl TrustStore {
    pub fn new(tenant_id: Uuid, roots: Vec<RootKey>) -> Self {
        TrustStore {
            tenant_id,
            roots,
            manifest: None,
            manifest_sha256: None,
        }
    }

    pub fn manifest_version(&self) -> i64 {
        self.manifest.as_ref().map_or(0, |m| m.version)
    }

    /// Whether the held manifest was stored by a build that didn't know the role of one of its
    /// keys. The role is lost in the stored state, so a newer build asks for that manifest again.
    pub fn has_unknown_roles(&self) -> bool {
        self.manifest
            .as_ref()
            .is_some_and(|m| m.keys.iter().any(|k| k.role == KeyRole::Unknown))
    }

    fn revoked(&self) -> BTreeSet<&str> {
        self.manifest
            .as_ref()
            .map(|m| m.revoked.iter().map(String::as_str).collect())
            .unwrap_or_default()
    }

    /// Accept a newer key manifest signed by a currently trusted root.
    /// Returns `Ok(false)` when the same manifest is already held.
    pub fn accept_manifest(&mut self, env: &Envelope) -> Result<bool, VerifyError> {
        if env.payload_type != PayloadType::KeyManifest {
            return Err(VerifyError::WrongRole {
                kid: env.kid.clone(),
                payload: env.payload_type,
            });
        }
        let revoked = self.revoked();
        if revoked.contains(env.kid.as_str()) {
            return Err(VerifyError::Revoked(env.kid.clone()));
        }
        let root = self
            .roots
            .iter()
            .find(|r| r.kid == env.kid)
            .ok_or_else(|| VerifyError::UnknownKey(env.kid.clone()))?;
        if !root.status.verifies() {
            return Err(VerifyError::Revoked(env.kid.clone()));
        }
        if root.alg != PRIMARY_ALG {
            return Err(VerifyError::UnsupportedAlgorithm(env.kid.clone()));
        }
        let bytes = env.verify_with(&verifying_key(&root.public_key)?)?;
        // The requirement of the manifest held now: a new manifest can't lift it without meeting it.
        let mut required = self
            .manifest
            .as_ref()
            .map(|m| m.require_algs.clone())
            .unwrap_or_default();
        // Both keys are checked: once an ML-DSA root is active, its signature is mandatory too.
        if self
            .roots
            .iter()
            .any(|r| r.alg == crate::pq::ALG && r.status == KeyStatus::Active)
        {
            required.push(crate::pq::ALG.into());
        }
        let roots = &self.roots;
        env.verify_extra(&bytes, &required, |kid| {
            let r = roots.iter().find(|r| r.kid == kid)?;
            Some(if !r.status.verifies() || revoked.contains(kid) {
                Err(VerifyError::Revoked(kid.into()))
            } else {
                Ok((r.alg.as_str(), r.public_key.as_str()))
            })
        })?;
        let m: KeyManifest = parse_payload(&bytes)?;
        if m.tenant_id != self.tenant_id {
            return Err(VerifyError::WrongTenant);
        }
        let hash = crate::secrets::sha256_hex(&bytes);
        let held = self.manifest_version();
        if m.version == held && held > 0 {
            return if self.manifest_sha256.as_deref() == Some(hash.as_str()) {
                // The same signed bytes, read by a build that may know more roles than the one
                // that stored them: keep what this build reads.
                self.manifest = Some(m);
                Ok(false)
            } else {
                Err(VerifyError::Conflict(held))
            };
        }
        if m.version < held {
            return Err(VerifyError::Downgrade {
                held,
                got: m.version,
            });
        }
        let roots: Vec<RootKey> = m
            .trust_roots
            .iter()
            .filter(|r| r.status.verifies() && !m.revoked.contains(&r.kid))
            .cloned()
            .collect();
        if roots.is_empty() {
            return Err(VerifyError::Payload(
                "manifest names no usable trust root".into(),
            ));
        }
        self.roots = roots;
        self.manifest = Some(m);
        self.manifest_sha256 = Some(hash);
        Ok(true)
    }

    /// Full verification of a non-manifest envelope (contract §3 steps 1–5).
    pub fn verify(&self, env: &Envelope, now: DateTime<Utc>) -> Result<Vec<u8>, VerifyError> {
        if env.format != ENVELOPE_FORMAT {
            return Err(VerifyError::UnsupportedFormat(env.format.clone()));
        }
        if self.revoked().contains(env.kid.as_str()) {
            return Err(VerifyError::Revoked(env.kid.clone()));
        }
        let manifest = self
            .manifest
            .as_ref()
            .ok_or_else(|| VerifyError::UnknownKey(env.kid.clone()))?;
        let key = manifest
            .keys
            .iter()
            .find(|k| k.kid == env.kid)
            .ok_or_else(|| VerifyError::UnknownKey(env.kid.clone()))?;
        if !key.status.verifies() {
            return Err(VerifyError::Revoked(env.kid.clone()));
        }
        if !key.role.covers(env.payload_type) || key.role == KeyRole::TrustRoot {
            return Err(VerifyError::WrongRole {
                kid: env.kid.clone(),
                payload: env.payload_type,
            });
        }
        if now > key.valid_until || now < key.valid_from - Duration::hours(VALID_FROM_SKEW_HOURS) {
            return Err(VerifyError::KeyNotValid(env.kid.clone()));
        }
        if key.alg != PRIMARY_ALG {
            return Err(VerifyError::UnsupportedAlgorithm(env.kid.clone()));
        }
        let payload = env.verify_with(&verifying_key(&key.public_key)?)?;
        let revoked = self.revoked();
        // Both keys are checked: an active ML-DSA key of a role that signs this payload makes
        // its signature mandatory, besides what `require_algs` asks for fleet-wide.
        let mut required = manifest.require_algs.clone();
        if manifest.keys.iter().any(|k| {
            k.alg == crate::pq::ALG
                && k.status == KeyStatus::Active
                && k.role != KeyRole::TrustRoot
                && k.role.covers(env.payload_type)
                && !revoked.contains(k.kid.as_str())
        }) {
            required.push(crate::pq::ALG.into());
        }
        env.verify_extra(&payload, &required, |kid| {
            let k = manifest.keys.iter().find(|k| k.kid == kid)?;
            Some(if !k.status.verifies() || revoked.contains(kid) {
                Err(VerifyError::Revoked(kid.into()))
            } else if !k.role.covers(env.payload_type) || k.role == KeyRole::TrustRoot {
                Err(VerifyError::WrongRole {
                    kid: kid.into(),
                    payload: env.payload_type,
                })
            } else if now > k.valid_until
                || now < k.valid_from - Duration::hours(VALID_FROM_SKEW_HOURS)
            {
                Err(VerifyError::KeyNotValid(kid.into()))
            } else {
                Ok((k.alg.as_str(), k.public_key.as_str()))
            })
        })?;
        Ok(payload)
    }

    /// Verify and parse in one step.
    pub fn open<T: DeserializeOwned>(
        &self,
        env: &Envelope,
        now: DateTime<Utc>,
    ) -> Result<T, VerifyError> {
        parse_payload(&self.verify(env, now)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::signing_kid;
    use serde_json::json;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }
    fn pk(k: &SigningKey) -> String {
        b64(k.verifying_key().as_bytes())
    }
    fn kid(role: KeyRole, v: i32, k: &SigningKey) -> String {
        signing_kid(role, v, k.verifying_key().as_bytes())
    }
    fn t(s: &str) -> DateTime<Utc> {
        s.parse().unwrap()
    }

    fn manifest(
        version: i64,
        roots: Vec<RootKey>,
        keys: Vec<ManifestKey>,
        revoked: Vec<String>,
    ) -> KeyManifest {
        KeyManifest {
            format: KEY_MANIFEST_FORMAT.into(),
            tenant_id: crate::DEFAULT_TENANT_ID,
            version,
            issued_at: t("2026-11-25T00:00:00Z"),
            trust_roots: roots,
            keys,
            revoked,
            require_algs: vec![],
        }
    }

    fn mkey(role: KeyRole, v: i32, k: &SigningKey, status: KeyStatus) -> ManifestKey {
        ManifestKey {
            kid: kid(role, v, k),
            role,
            alg: "ed25519".into(),
            public_key: pk(k),
            status,
            valid_from: t("2026-11-01T00:00:00Z"),
            valid_until: t("2028-11-01T00:00:00Z"),
        }
    }

    fn root(k: &SigningKey, v: i32, status: KeyStatus) -> RootKey {
        RootKey {
            kid: kid(KeyRole::TrustRoot, v, k),
            alg: "ed25519".into(),
            public_key: pk(k),
            status,
        }
    }

    fn store_with(root_key: &SigningKey, keys: Vec<ManifestKey>) -> TrustStore {
        let r = root(root_key, 1, KeyStatus::Active);
        let mut s = TrustStore::new(crate::DEFAULT_TENANT_ID, vec![r.clone()]);
        let m = manifest(1, vec![r.clone()], keys, vec![]);
        let env = Envelope::sign(PayloadType::KeyManifest, &r.kid, root_key, &m).unwrap();
        assert!(s.accept_manifest(&env).unwrap());
        s
    }

    /// An ML-DSA-65 key for `role`, from a seed byte.
    fn pq_key(
        role: KeyRole,
        v: i32,
        seed: u8,
        status: KeyStatus,
    ) -> (crate::pq::MlDsaKey, ManifestKey) {
        let k = crate::pq::MlDsaKey::from_seed(&[seed; 32]);
        let raw = k.public_key();
        let mk = ManifestKey {
            kid: signing_kid(role, v, &raw),
            role,
            alg: crate::pq::ALG.into(),
            public_key: b64(&raw),
            status,
            valid_from: t("2026-11-01T00:00:00Z"),
            valid_until: t("2028-11-01T00:00:00Z"),
        };
        (k, mk)
    }

    /// Dual signing (docs/contracts/v1.md §29): an ML-DSA-65 signature beside the Ed25519 one is
    /// checked when present, must be from a key of the right role, may be required by the
    /// manifest, and never stops a verifier that only knows Ed25519.
    #[test]
    fn dual_signatures_with_ml_dsa() {
        let (rk, pkey) = (key(1), key(2));
        // Announced (`next`): checked when present, not yet mandatory.
        let (pq, pq_next) = pq_key(KeyRole::Policy, 2, 9, KeyStatus::Next);
        let (cq, cq_mk) = pq_key(KeyRole::Command, 2, 10, KeyStatus::Next);
        let s = store_with(
            &rk,
            vec![
                mkey(KeyRole::Policy, 1, &pkey, KeyStatus::Active),
                pq_next.clone(),
                cq_mk.clone(),
            ],
        );
        let pq_mk = ManifestKey {
            status: KeyStatus::Active,
            ..pq_next.clone()
        };
        let now = t("2026-12-01T00:00:00Z");
        let pkid = kid(KeyRole::Policy, 1, &pkey);
        let mut env =
            Envelope::sign(PayloadType::PolicyVersion, &pkid, &pkey, &json!({"x": 1})).unwrap();
        let single = env.clone();
        env.add_mldsa(&pq_mk.kid, &pq).unwrap();
        assert_eq!(env.sigs.len(), 1);
        assert_eq!(s.verify(&env, now).unwrap(), br#"{"x":1}"#);
        // Not required yet: an envelope with Ed25519 only still verifies.
        assert!(s.verify(&single, now).is_ok());
        // Once the ML-DSA policy key is active, both keys are checked: Ed25519 alone is refused.
        let strict = store_with(
            &rk,
            vec![
                mkey(KeyRole::Policy, 1, &pkey, KeyStatus::Active),
                pq_mk.clone(),
            ],
        );
        assert_eq!(
            strict.verify(&single, now),
            Err(VerifyError::MissingSignature(crate::pq::ALG.into()))
        );
        assert!(strict.verify(&env, now).is_ok());
        // A verifier that drops `sigs` (an older agent) still verifies the same JSON.
        let mut v = serde_json::to_value(&env).unwrap();
        assert!(v["sigs"].is_array());
        v.as_object_mut().unwrap().remove("sigs");
        let older: Envelope = serde_json::from_value(v).unwrap();
        assert!(s.verify(&older, now).is_ok());
        // A tampered ML-DSA signature is refused even though Ed25519 verifies.
        let mut bad = env.clone();
        let mut raw = unb64(&bad.sigs[0].sig).unwrap();
        raw[100] ^= 1;
        bad.sigs[0].sig = b64(&raw);
        assert_eq!(s.verify(&bad, now), Err(VerifyError::BadSignature));
        // An ML-DSA command key can't add a signature to a policy.
        let mut wrong = single.clone();
        wrong.add_mldsa(&cq_mk.kid, &cq).unwrap();
        assert!(matches!(
            s.verify(&wrong, now),
            Err(VerifyError::WrongRole { .. })
        ));
        // Unknown algorithms are ignored (must-ignore).
        let mut other = single.clone();
        other.sigs.push(ExtraSig {
            alg: "slh-dsa-x".into(),
            kid: "k".into(),
            sig: "AA".into(),
        });
        assert!(s.verify(&other, now).is_ok());
        // An ML-DSA key can never be the primary signer.
        let mut prim = single.clone();
        prim.kid = pq_mk.kid.clone();
        assert!(matches!(
            s.verify(&prim, now),
            Err(VerifyError::UnsupportedAlgorithm(_))
        ));

        // The manifest requires ML-DSA: Ed25519 alone is refused, both together pass.
        let r = root(&rk, 1, KeyStatus::Active);
        let (rq, rq_root_mk) = pq_key(KeyRole::TrustRoot, 2, 11, KeyStatus::Active);
        let rq_root = RootKey {
            kid: rq_root_mk.kid.clone(),
            alg: crate::pq::ALG.into(),
            public_key: rq_root_mk.public_key.clone(),
            status: KeyStatus::Active,
        };
        let mut req = manifest(
            2,
            vec![r.clone(), rq_root.clone()],
            vec![
                mkey(KeyRole::Policy, 1, &pkey, KeyStatus::Active),
                pq_mk.clone(),
            ],
            vec![],
        );
        req.require_algs = vec![crate::pq::ALG.into()];
        let mut s2 = s.clone();
        let menv = Envelope::sign(PayloadType::KeyManifest, &r.kid, &rk, &req).unwrap();
        assert!(s2.accept_manifest(&menv).unwrap());
        assert_eq!(
            s2.verify(&single, now),
            Err(VerifyError::MissingSignature(crate::pq::ALG.into()))
        );
        assert!(s2.verify(&env, now).is_ok());
        // The next manifest must carry the ML-DSA root's signature too, so the requirement can't
        // be lifted by a manifest signed with Ed25519 alone.
        let mut lift = manifest(3, vec![r.clone(), rq_root.clone()], vec![], vec![]);
        lift.require_algs = vec![];
        let lift_env = Envelope::sign(PayloadType::KeyManifest, &r.kid, &rk, &lift).unwrap();
        assert_eq!(
            s2.clone().accept_manifest(&lift_env),
            Err(VerifyError::MissingSignature(crate::pq::ALG.into()))
        );
        let mut both = lift_env.clone();
        both.add_mldsa(&rq_root.kid, &rq).unwrap();
        assert!(s2.accept_manifest(&both).unwrap());
    }

    #[test]
    fn signs_and_verifies_with_roles() {
        let (rk, pkey, ckey) = (key(1), key(2), key(3));
        let s = store_with(
            &rk,
            vec![
                mkey(KeyRole::Policy, 1, &pkey, KeyStatus::Active),
                mkey(KeyRole::Command, 1, &ckey, KeyStatus::Active),
            ],
        );
        let now = t("2026-12-01T00:00:00Z");
        let env = Envelope::sign(
            PayloadType::PolicyVersion,
            &kid(KeyRole::Policy, 1, &pkey),
            &pkey,
            &json!({"x": 1}),
        )
        .unwrap();
        assert_eq!(s.verify(&env, now).unwrap(), br#"{"x":1}"#);

        // A command key can't sign a policy, even with a valid signature.
        let bad = Envelope::sign(
            PayloadType::PolicyVersion,
            &kid(KeyRole::Command, 1, &ckey),
            &ckey,
            &json!({}),
        )
        .unwrap();
        assert!(matches!(
            s.verify(&bad, now),
            Err(VerifyError::WrongRole { .. })
        ));

        // Retyping the envelope breaks the signature (type is bound into it).
        let mut retyped = Envelope::sign(
            PayloadType::Command,
            &kid(KeyRole::Command, 1, &ckey),
            &ckey,
            &json!({}),
        )
        .unwrap();
        retyped.payload_type = PayloadType::Timestamp;
        assert_eq!(s.verify(&retyped, now), Err(VerifyError::BadSignature));

        // Tampered payload.
        let mut tampered = env.clone();
        tampered.payload = b64(br#"{"x":2}"#);
        assert_eq!(s.verify(&tampered, now), Err(VerifyError::BadSignature));

        // Expired key.
        assert!(matches!(
            s.verify(&env, t("2029-01-01T00:00:00Z")),
            Err(VerifyError::KeyNotValid(_))
        ));
        // Unknown format.
        let mut f = env.clone();
        f.format = "envelope@9".into();
        assert!(matches!(
            s.verify(&f, now),
            Err(VerifyError::UnsupportedFormat(_))
        ));
    }

    #[test]
    fn manifest_rotation_downgrade_and_revocation() {
        let (rk, p1, p2) = (key(1), key(2), key(4));
        let r = root(&rk, 1, KeyStatus::Active);
        let mut s = store_with(&rk, vec![mkey(KeyRole::Policy, 1, &p1, KeyStatus::Active)]);
        let now = t("2026-12-01T00:00:00Z");
        let old = Envelope::sign(
            PayloadType::PolicyVersion,
            &kid(KeyRole::Policy, 1, &p1),
            &p1,
            &json!({}),
        )
        .unwrap();

        // v2: p2 announced as next, p1 still active. Both verify.
        let m2 = manifest(
            2,
            vec![r.clone()],
            vec![
                mkey(KeyRole::Policy, 1, &p1, KeyStatus::Active),
                mkey(KeyRole::Policy, 2, &p2, KeyStatus::Next),
            ],
            vec![],
        );
        let e2 = Envelope::sign(PayloadType::KeyManifest, &r.kid, &rk, &m2).unwrap();
        assert!(s.accept_manifest(&e2).unwrap());
        assert!(!s.accept_manifest(&e2).unwrap()); // same manifest again: no-op
        let new = Envelope::sign(
            PayloadType::PolicyVersion,
            &kid(KeyRole::Policy, 2, &p2),
            &p2,
            &json!({}),
        )
        .unwrap();
        assert!(s.verify(&old, now).is_ok() && s.verify(&new, now).is_ok());

        // Emergency: v3 revokes p1 at once.
        let m3 = manifest(
            3,
            vec![r.clone()],
            vec![mkey(KeyRole::Policy, 2, &p2, KeyStatus::Active)],
            vec![kid(KeyRole::Policy, 1, &p1)],
        );
        let e3 = Envelope::sign(PayloadType::KeyManifest, &r.kid, &rk, &m3).unwrap();
        s.accept_manifest(&e3).unwrap();
        assert!(matches!(s.verify(&old, now), Err(VerifyError::Revoked(_))));
        assert!(s.verify(&new, now).is_ok());

        // Replaying v2 is a downgrade.
        assert!(matches!(
            s.accept_manifest(&e2),
            Err(VerifyError::Downgrade { held: 3, got: 2 })
        ));
        // Same version, different content: conflict.
        let m3b = manifest(3, vec![r.clone()], vec![], vec![]);
        let e3b = Envelope::sign(PayloadType::KeyManifest, &r.kid, &rk, &m3b).unwrap();
        assert_eq!(s.accept_manifest(&e3b), Err(VerifyError::Conflict(3)));
    }

    #[test]
    fn trust_root_rotation_walks_forward() {
        let (r1k, r2k, p) = (key(1), key(5), key(2));
        let (r1, r2) = (
            root(&r1k, 1, KeyStatus::Active),
            root(&r2k, 2, KeyStatus::Active),
        );
        let mut s = store_with(&r1k, vec![mkey(KeyRole::Policy, 1, &p, KeyStatus::Active)]);
        // v2, signed by the old root, hands over to the new root.
        let m2 = manifest(
            2,
            vec![
                RootKey {
                    status: KeyStatus::Retiring,
                    ..r1.clone()
                },
                r2.clone(),
            ],
            vec![],
            vec![],
        );
        s.accept_manifest(&Envelope::sign(PayloadType::KeyManifest, &r1.kid, &r1k, &m2).unwrap())
            .unwrap();
        // v3, signed by the new root only, drops the old one.
        let m3 = manifest(
            3,
            vec![r2.clone()],
            vec![mkey(KeyRole::Policy, 1, &p, KeyStatus::Active)],
            vec![],
        );
        s.accept_manifest(&Envelope::sign(PayloadType::KeyManifest, &r2.kid, &r2k, &m3).unwrap())
            .unwrap();
        // The old root can no longer sign manifests.
        let m4 = manifest(4, vec![r1.clone()], vec![], vec![]);
        let e4 = Envelope::sign(PayloadType::KeyManifest, &r1.kid, &r1k, &m4).unwrap();
        assert!(matches!(
            s.accept_manifest(&e4),
            Err(VerifyError::UnknownKey(_))
        ));
        // A policy key can never sign a manifest, even if listed as a root by mistake.
        let fake = Envelope::sign(
            PayloadType::KeyManifest,
            &kid(KeyRole::Policy, 1, &p),
            &p,
            &m4,
        )
        .unwrap();
        assert!(s.accept_manifest(&fake).is_err());
    }

    #[test]
    fn wrong_tenant_manifest_rejected() {
        let rk = key(1);
        let r = root(&rk, 1, KeyStatus::Active);
        let mut s = TrustStore::new(crate::DEFAULT_TENANT_ID, vec![r.clone()]);
        let mut m = manifest(1, vec![r.clone()], vec![], vec![]);
        m.tenant_id = Uuid::nil();
        let env = Envelope::sign(PayloadType::KeyManifest, &r.kid, &rk, &m).unwrap();
        assert_eq!(s.accept_manifest(&env), Err(VerifyError::WrongTenant));
    }

    #[test]
    fn envelope_ignores_unknown_fields() {
        let rk = key(1);
        let env = Envelope::sign(PayloadType::Command, "k", &rk, &json!({})).unwrap();
        let mut v = serde_json::to_value(&env).unwrap();
        v["future"] = json!(true);
        let back: Envelope = serde_json::from_value(v).unwrap();
        assert_eq!(back, env);
        let unknown: Envelope = serde_json::from_value(
            json!({"format":"envelope@1","type":"teleport","kid":"k","payload":"","sig":""}),
        )
        .unwrap();
        assert_eq!(unknown.payload_type, PayloadType::Unknown);
    }
}
