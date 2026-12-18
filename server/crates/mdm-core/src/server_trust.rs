// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The signed list of root CAs a device trusts its server by (`server_trust@1`,
//! docs/contracts/v1.md §50; docs/design/root-ca-rotation.md). Signed with the policy key, it
//! brings a new root to devices before the server uses it and is the only way to drop an old one.
//! This module checks a list; the agents add its roots at once and drop others only after a
//! connection with the listed ones alone has worked. Java twin: `core/ServerTrust`.
//!
//! The list also names revoked CA certificates (§50.1 `revoked`): an intermediate whose key may be
//! in other hands. Agents refuse every server chain that presents one, from the moment they take
//! the list, so a leaked intermediate stops working without a root rotation. Each is named by its
//! certificate's hash and its key's (SubjectPublicKeyInfo) hash, since whoever holds the leaked key
//! can re-sign the certificate into a valid copy with another hash.

use crate::envelope::{parse_payload, unb64, Envelope, TrustStore, VerifyError};
use crate::keys::PayloadType;
use crate::secrets::sha256_hex;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const FORMAT: &str = "server_trust@1";

/// Where a root stands in its rotation. Only these three are trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RootStatus {
    /// Known to devices, not used by the server yet.
    Next,
    Active,
    /// Replaced, still trusted until it is retired.
    Retiring,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedRoot {
    /// SHA-256 (hex) of the DER certificate: the pin.
    pub sha256: String,
    pub certificate_pem: String,
    pub status: RootStatus,
}

/// A CA certificate devices refuse in any chain the server presents (§50.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokedCa {
    /// SHA-256 (hex) of the DER certificate.
    pub sha256: String,
    /// SHA-256 (hex) of its SubjectPublicKeyInfo (mdm_pki::spki_sha256): every certificate of
    /// that key is refused, so a copy re-signed with the leaked key (another valid ECDSA
    /// signature, another certificate hash) is too. Optional for readers; the server always sends
    /// it (§50.6).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spki_sha256: Option<String>,
}

/// The signed payload. Readers ignore unknown fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerTrust {
    pub format: String,
    pub tenant_id: Uuid,
    pub version: i64,
    pub issued_at: DateTime<Utc>,
    pub roots: Vec<TrustedRoot>,
    /// Revoked CA certificates. Left out while there are none, so lists without revocations are
    /// signed as before.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revoked: Vec<RevokedCa>,
}

impl ServerTrust {
    /// The roots to trust.
    pub fn trusted(&self) -> impl Iterator<Item = &TrustedRoot> {
        self.roots
            .iter()
            .filter(|r| r.status != RootStatus::Unknown)
    }

    /// The revoked certificates' hashes, lowercase.
    pub fn revoked_sha256(&self) -> Vec<String> {
        self.revoked
            .iter()
            .map(|r| r.sha256.to_ascii_lowercase())
            .collect()
    }

    /// The revoked certificates' key hashes (SubjectPublicKeyInfo), lowercase.
    pub fn revoked_spki_sha256(&self) -> Vec<String> {
        self.revoked
            .iter()
            .filter_map(|r| r.spki_sha256.as_ref())
            .map(|h| h.to_ascii_lowercase())
            .collect()
    }
}

/// Whether `s` is a SHA-256 in hex.
fn is_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// A list a device took, with what tells a changed list of the same version apart.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Held {
    pub list: ServerTrust,
    pub payload_sha256: String,
}

/// DER of a PEM certificate.
fn pem_der(pem: &str) -> Option<Vec<u8>> {
    let body: String = pem
        .lines()
        .map(str::trim)
        .skip_while(|l| *l != "-----BEGIN CERTIFICATE-----")
        .skip(1)
        .take_while(|l| !l.starts_with("-----END"))
        .collect();
    unb64(
        &body
            .trim_end_matches('=')
            .replace('+', "-")
            .replace('/', "_"),
    )
    .filter(|d| !d.is_empty())
}

/// Check a list against the held key manifest and the list held now (§50.1). `Ok(None)`: the one
/// already held.
pub fn accept(
    trust: &TrustStore,
    held: Option<&Held>,
    env: &Envelope,
    now: DateTime<Utc>,
) -> Result<Option<Held>, VerifyError> {
    if env.payload_type != PayloadType::ServerTrust {
        return Err(VerifyError::WrongRole {
            kid: env.kid.clone(),
            payload: env.payload_type,
        });
    }
    let bytes = trust.verify(env, now)?;
    let list: ServerTrust = parse_payload(&bytes)?;
    if list.format != FORMAT {
        return Err(VerifyError::UnsupportedFormat(list.format));
    }
    if list.tenant_id != trust.tenant_id {
        return Err(VerifyError::WrongTenant);
    }
    let payload_sha256 = sha256_hex(&bytes);
    if let Some(h) = held {
        if list.version < h.list.version {
            return Err(VerifyError::Downgrade {
                held: h.list.version,
                got: list.version,
            });
        }
        if list.version == h.list.version {
            return if h.payload_sha256 == payload_sha256 {
                Ok(None)
            } else {
                Err(VerifyError::Conflict(list.version))
            };
        }
    }
    if list.version < 1 {
        return Err(VerifyError::Payload("version must be at least 1".into()));
    }
    if list.trusted().next().is_none() {
        return Err(VerifyError::Payload("the list names no usable root".into()));
    }
    for r in &list.roots {
        let der = pem_der(&r.certificate_pem);
        if der.is_none_or(|d| !sha256_hex(&d).eq_ignore_ascii_case(&r.sha256)) {
            return Err(VerifyError::Payload(
                "a root's hash is not that of its certificate".into(),
            ));
        }
    }
    for r in &list.revoked {
        if !is_sha256(&r.sha256) {
            return Err(VerifyError::Payload(
                "a revoked certificate's hash is not a SHA-256".into(),
            ));
        }
        if r.spki_sha256.as_deref().is_some_and(|h| !is_sha256(h)) {
            return Err(VerifyError::Payload(
                "a revoked key's hash is not a SHA-256".into(),
            ));
        }
        if list
            .trusted()
            .any(|t| t.sha256.eq_ignore_ascii_case(&r.sha256))
        {
            return Err(VerifyError::Payload(
                "a root is both trusted and revoked".into(),
            ));
        }
    }
    Ok(Some(Held {
        list,
        payload_sha256,
    }))
}
