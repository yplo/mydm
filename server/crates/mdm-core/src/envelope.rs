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
}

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
        }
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
        let bytes = env.verify_with(&verifying_key(&root.public_key)?)?;
        let m: KeyManifest = parse_payload(&bytes)?;
        if m.tenant_id != self.tenant_id {
            return Err(VerifyError::WrongTenant);
        }
        let hash = crate::secrets::sha256_hex(&bytes);
        let held = self.manifest_version();
        if m.version == held && held > 0 {
            return if self.manifest_sha256.as_deref() == Some(hash.as_str()) {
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
        env.verify_with(&verifying_key(&key.public_key)?)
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
