// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The signed list of root CAs a device trusts its server by (`server_trust@1`,
//! docs/contracts/v1.md §50; docs/design/root-ca-rotation.md). Signed with the policy key, it
//! brings a new root to devices before the server uses it and is the only way to drop an old one.
//! This module checks a list; the agents add its roots at once and drop others only after a
//! connection with the listed ones alone has worked. Java twin: `core/ServerTrust`.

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

/// The signed payload. Readers ignore unknown fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerTrust {
    pub format: String,
    pub tenant_id: Uuid,
    pub version: i64,
    pub issued_at: DateTime<Utc>,
    pub roots: Vec<TrustedRoot>,
}

impl ServerTrust {
    /// The roots to trust.
    pub fn trusted(&self) -> impl Iterator<Item = &TrustedRoot> {
        self.roots
            .iter()
            .filter(|r| r.status != RootStatus::Unknown)
    }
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
    Ok(Some(Held {
        list,
        payload_sha256,
    }))
}
