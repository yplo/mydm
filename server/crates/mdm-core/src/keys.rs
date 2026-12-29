// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Signing-key roles, statuses and key ids (PLAN.md, "Key inventory and rotation").
//!
//! Agents trust one per-tenant **trust root** and learn every other signing
//! key from a signed, versioned **key manifest**. Each key has a role, and a
//! signature is accepted only from a key whose role covers the payload type,
//! so a leaked command key can't publish a policy or sign an agent update.
//!
//! Rotation is staged: a new key is announced as `next`, then becomes
//! `active` (the old active key moves to `retiring` and still verifies during
//! the overlap window), then `retired`. `revoked` is the emergency path.

use serde::{Deserialize, Serialize};
use std::{fmt, str::FromStr};

/// Role of an Ed25519 signing key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyRole {
    /// Signs key manifests only. Offline.
    TrustRoot,
    /// Policy versions, group manifests, `agent_config`, `server_trust`, mesh ACLs, compliance profiles.
    Policy,
    /// Commands, plan approvals, signed timestamps, discovery documents. Online.
    Command,
    /// Agent binaries and packages, upgrade, content and update bundles. Offline.
    Release,
    /// X25519 key devices seal escrowed passwords to (`vault_seal@1`). Online, under the KEK.
    /// Never signs: it covers no payload type (PLAN.md, "Credential vault").
    Vault,
    /// The publisher's agent index key, listed so devices may take the versions that index names
    /// without a release signed by the tenant (docs/contracts/v1.md §14.1). Offline at the
    /// publisher, never held here. It covers no envelope: it is only looked up by
    /// [`crate::updates::open_index_trusted`], so it can't sign anything else.
    Publisher,
    /// Must-ignore: a role this build does not know. Never covers anything.
    #[serde(other)]
    Unknown,
}

/// What a signature is over; decides which role may sign it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PayloadType {
    KeyManifest,
    PolicyVersion,
    GroupManifest,
    /// The groups a device is in now, signed for that device (`group_membership@1`, contract §7).
    GroupMembership,
    AgentConfig,
    ServerTrust,
    MeshAcl,
    ComplianceProfile,
    Command,
    PlanApproval,
    Timestamp,
    Discovery,
    /// Signed compliance evidence report for auditors (`compliance_evidence@1`, contract §30).
    ComplianceEvidence,
    AgentRelease,
    UpgradeBundle,
    ContentBundle,
    UpdateBundle,
    #[serde(other)]
    Unknown,
}

impl KeyRole {
    pub fn as_str(self) -> &'static str {
        match self {
            KeyRole::TrustRoot => "trust_root",
            KeyRole::Policy => "policy",
            KeyRole::Command => "command",
            KeyRole::Release => "release",
            KeyRole::Vault => "vault",
            KeyRole::Publisher => "publisher",
            KeyRole::Unknown => "unknown",
        }
    }

    /// Whether a key of this role may sign `payload`.
    pub fn covers(self, payload: PayloadType) -> bool {
        use PayloadType as P;
        matches!(
            (self, payload),
            (KeyRole::TrustRoot, P::KeyManifest)
                | (
                    KeyRole::Policy,
                    P::PolicyVersion
                        | P::GroupManifest
                        | P::AgentConfig
                        | P::ServerTrust
                        | P::MeshAcl
                        | P::ComplianceProfile
                )
                | (
                    KeyRole::Command,
                    P::Command
                        | P::PlanApproval
                        | P::Timestamp
                        | P::Discovery
                        | P::ComplianceEvidence
                        | P::GroupMembership
                )
                | (
                    KeyRole::Release,
                    P::AgentRelease | P::UpgradeBundle | P::ContentBundle | P::UpdateBundle
                )
        )
    }
}

impl fmt::Display for KeyRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for KeyRole {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "trust_root" => Ok(KeyRole::TrustRoot),
            "policy" => Ok(KeyRole::Policy),
            "command" => Ok(KeyRole::Command),
            "release" => Ok(KeyRole::Release),
            "vault" => Ok(KeyRole::Vault),
            "publisher" => Ok(KeyRole::Publisher),
            other => Err(format!("unknown key role `{other}`")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KeyStatus {
    /// Announced in the manifest, not signing yet; already accepted for verification.
    Next,
    /// The one key of its role that signs new payloads.
    Active,
    /// Replaced; still verifies during the overlap window.
    Retiring,
    /// No longer accepted.
    Retired,
    /// Emergency: rejected at once, whatever its dates.
    Revoked,
    #[serde(other)]
    Unknown,
}

impl KeyStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            KeyStatus::Next => "next",
            KeyStatus::Active => "active",
            KeyStatus::Retiring => "retiring",
            KeyStatus::Retired => "retired",
            KeyStatus::Revoked => "revoked",
            KeyStatus::Unknown => "unknown",
        }
    }

    /// Whether signatures by a key in this status are still accepted.
    pub fn verifies(self) -> bool {
        matches!(
            self,
            KeyStatus::Next | KeyStatus::Active | KeyStatus::Retiring
        )
    }
}

impl FromStr for KeyStatus {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "next" => Ok(KeyStatus::Next),
            "active" => Ok(KeyStatus::Active),
            "retiring" => Ok(KeyStatus::Retiring),
            "retired" => Ok(KeyStatus::Retired),
            "revoked" => Ok(KeyStatus::Revoked),
            other => Err(format!("unknown key status `{other}`")),
        }
    }
}

/// Key id for a signing key: `<role>-<version>-<first 16 hex of sha256(public key)>`,
/// for example `command-3-1f2e3d4c5b6a7980`. Stable and unique per tenant.
pub fn signing_kid(role: KeyRole, version: i32, public_key: &[u8]) -> String {
    let fp = crate::secrets::sha256_hex(public_key);
    format!("{}-{version}-{}", role.as_str(), &fp[..16])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roles_are_separated() {
        assert!(KeyRole::Command.covers(PayloadType::Command));
        assert!(KeyRole::Command.covers(PayloadType::Discovery));
        assert!(KeyRole::Command.covers(PayloadType::GroupMembership));
        assert!(!KeyRole::Policy.covers(PayloadType::GroupMembership));
        assert!(KeyRole::Command.covers(PayloadType::ComplianceEvidence));
        assert!(!KeyRole::Policy.covers(PayloadType::ComplianceEvidence));
        assert!(!KeyRole::Command.covers(PayloadType::PolicyVersion));
        assert!(!KeyRole::Command.covers(PayloadType::AgentRelease));
        assert!(!KeyRole::Policy.covers(PayloadType::Command));
        assert!(KeyRole::TrustRoot.covers(PayloadType::KeyManifest));
        assert!(!KeyRole::TrustRoot.covers(PayloadType::PolicyVersion));
        assert!(!KeyRole::Unknown.covers(PayloadType::Command));
        assert!(!KeyRole::Release.covers(PayloadType::Unknown));
        for p in [
            PayloadType::Command,
            PayloadType::PolicyVersion,
            PayloadType::KeyManifest,
            PayloadType::AgentRelease,
        ] {
            assert!(!KeyRole::Vault.covers(p), "the vault key never signs");
            assert!(!KeyRole::Publisher.covers(p), "it signs no envelope");
        }
    }

    #[test]
    fn unknown_values_parse_to_unknown() {
        let r: KeyRole = serde_json::from_str("\"quantum\"").unwrap();
        assert_eq!(r, KeyRole::Unknown);
        let s: KeyStatus = serde_json::from_str("\"frozen\"").unwrap();
        assert_eq!(s, KeyStatus::Unknown);
        assert!(!s.verifies());
    }

    #[test]
    fn kid_format() {
        let kid = signing_kid(KeyRole::Command, 3, b"pk");
        assert!(kid.starts_with("command-3-"));
        assert_eq!(kid.len(), "command-3-".len() + 16);
    }
}
