// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! API versions, discovery and fallback (PLAN.md, "Versioned APIs and backward compatibility").
//!
//! - Each API lives under a versioned path: `/api/v<N>`, `/device/v<N>`.
//! - Within a version, change is additive only (see `api` for field rules).
//! - Breaking changes ship as the next version, served beside the old one;
//!   old versions answer with `Deprecation` and `Sunset` headers.
//! - Agents read `GET /device/discovery` (unversioned), send their supported
//!   versions in the `Mdm-Agent-Version` header, pick the highest common
//!   version with [`negotiate`], and on `404`, `410` or `426` retry the next
//!   lower version ([`fallback_order`]) down to the one they enrolled with.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Response header naming the major version that served a request.
pub const VERSION_HEADER: &str = "mdm-api-version";
/// Request header: `Mdm-Agent-Version: <agent semver>; device-api=<v>,<v>…`
pub const AGENT_VERSION_HEADER: &str = "mdm-agent-version";

/// Device API majors this build serves, newest first.
pub const DEVICE_API_VERSIONS: &[u32] = &[1];
/// Admin API majors this build serves, newest first.
pub const ADMIN_API_VERSIONS: &[u32] = &[1];
/// MQTT topic versions (`mdm/v<N>/{tenant}/…`) the broker serves.
pub const MQTT_TOPIC_VERSIONS: &[u32] = &[1];
/// Signed envelope formats the server can produce.
pub const ENVELOPE_FORMATS: &[&str] = &["envelope@1"];
/// Format of the discovery document itself.
pub const DISCOVERY_FORMAT: &str = "discovery@1";

/// HTTP statuses on which an agent falls back to its next lower version.
pub const FALLBACK_STATUSES: &[u16] = &[404, 410, 426];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VersionStatus {
    /// The newest version; new clients should use it.
    Current,
    /// Still fully served.
    Supported,
    /// Still served until `sunset`; clients should move on.
    Deprecated,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionInfo {
    /// Major version: 1 for `v1`.
    pub version: u32,
    /// Path prefix, e.g. `/device/v1`.
    pub path: String,
    pub status: VersionStatus,
    /// Date (YYYY-MM-DD) after which a deprecated version may be removed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sunset: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionsResponse {
    pub current: u32,
    pub versions: Vec<VersionInfo>,
}

/// List the versions of an API whose majors live under `base`.
pub fn versions_response(
    base: &str,
    served: &[u32],
    deprecated: &[(u32, &str)],
) -> VersionsResponse {
    let current = served.iter().copied().max().unwrap_or(1);
    let versions = served
        .iter()
        .map(|&v| {
            let dep = deprecated.iter().find(|(d, _)| *d == v);
            VersionInfo {
                version: v,
                path: format!("{base}/v{v}"),
                status: match dep {
                    Some(_) => VersionStatus::Deprecated,
                    None if v == current => VersionStatus::Current,
                    None => VersionStatus::Supported,
                },
                sunset: dep.map(|(_, s)| s.to_string()),
            }
        })
        .collect();
    VersionsResponse { current, versions }
}

/// `GET /device/discovery`. Signed with the tenant's command key once
/// `mdm-signer` exists; until then `kid` and `signature` are `None` and
/// agents must treat the document as unsigned.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveryDocument {
    pub format: String,
    pub server_time: DateTime<Utc>,
    pub device_api: VersionsResponse,
    pub mqtt_topic_versions: Vec<u32>,
    pub envelope_formats: Vec<String>,
    /// Setting type → majors the server can produce (`password` → `[1]` means `password@1`).
    #[serde(default)]
    pub setting_types: BTreeMap<String, Vec<u32>>,
    /// Latest key manifest version for the tenant, if one has been published.
    #[serde(default)]
    pub key_manifest_version: Option<i64>,
    /// Highest device API major shared with the calling agent, when it sent `Mdm-Agent-Version`.
    #[serde(default)]
    pub selected_device_api: Option<u32>,
    #[serde(default)]
    pub kid: Option<String>,
    #[serde(default)]
    pub signature: Option<String>,
}

/// The highest version both sides support, if any.
pub fn negotiate(client: &[u32], server: &VersionsResponse) -> Option<u32> {
    server
        .versions
        .iter()
        .map(|v| v.version)
        .filter(|v| client.contains(v))
        .max()
}

/// Order in which an agent tries versions: highest common first, then each
/// lower version it supports, down to `enrolled_with`.
pub fn fallback_order(client: &[u32], server: &VersionsResponse, enrolled_with: u32) -> Vec<u32> {
    let start = negotiate(client, server)
        .unwrap_or_else(|| client.iter().copied().max().unwrap_or(enrolled_with));
    let mut order: Vec<u32> = client
        .iter()
        .copied()
        .filter(|&v| v <= start && v >= enrolled_with)
        .collect();
    order.sort_unstable_by(|a, b| b.cmp(a));
    order.dedup();
    order
}

/// Parsed `Mdm-Agent-Version` header.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AgentVersion {
    pub agent: Option<String>,
    pub device_api: Vec<u32>,
}

/// Parse `1.4.2; device-api=2,1`. Unknown parameters are ignored, and a
/// malformed header yields what could be read rather than an error.
pub fn parse_agent_version(header: &str) -> AgentVersion {
    let mut out = AgentVersion::default();
    for (i, part) in header.split(';').map(str::trim).enumerate() {
        if let Some((k, v)) = part.split_once('=') {
            if k.trim().eq_ignore_ascii_case("device-api") {
                out.device_api = v
                    .split(',')
                    .filter_map(|n| n.trim().trim_start_matches('v').parse().ok())
                    .collect();
            }
        } else if i == 0 && !part.is_empty() {
            out.agent = Some(part.chars().take(64).collect());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_highest_shared_version() {
        let server = versions_response("/device", &[3, 2, 1], &[(1, "2027-12-31")]);
        assert_eq!(server.current, 3);
        assert_eq!(server.versions[2].status, VersionStatus::Deprecated);
        assert_eq!(server.versions[1].status, VersionStatus::Supported);
        assert_eq!(negotiate(&[4, 3, 2], &server), Some(3)); // newer agent, older server
        assert_eq!(negotiate(&[1], &server), Some(1)); // older agent, newer server
        assert_eq!(negotiate(&[9], &server), None);
    }

    #[test]
    fn fallback_walks_down_to_enrolled_version() {
        let server = versions_response("/device", &[3, 2, 1], &[]);
        assert_eq!(fallback_order(&[4, 3, 2, 1], &server, 2), vec![3, 2]);
        assert_eq!(fallback_order(&[1, 2], &server, 1), vec![2, 1]);
        // Discovery unavailable or no overlap: start from the agent's own newest.
        let old = versions_response("/device", &[1], &[]);
        assert_eq!(fallback_order(&[3, 2], &old, 2), vec![3, 2]);
    }

    #[test]
    fn parses_agent_header() {
        let h = parse_agent_version("1.4.2; device-api=2,v1; foo=bar");
        assert_eq!(h.agent.as_deref(), Some("1.4.2"));
        assert_eq!(h.device_api, vec![2, 1]);
        assert_eq!(parse_agent_version("garbage").device_api, Vec::<u32>::new());
    }

    #[test]
    fn discovery_ignores_unknown_fields() {
        let doc: DiscoveryDocument = serde_json::from_value(serde_json::json!({
            "format": "discovery@2", "server_time": "2026-11-25T00:00:00Z",
            "device_api": {"current": 2, "versions": [{"version": 2, "path": "/device/v2", "status": "current"},
                                                        {"version": 1, "path": "/device/v1", "status": "sunsetting"}]},
            "mqtt_topic_versions": [1], "envelope_formats": ["envelope@1"], "new_thing": 1
        }))
        .unwrap();
        assert_eq!(doc.device_api.versions[1].status, VersionStatus::Unknown);
        assert_eq!(negotiate(&[1], &doc.device_api), Some(1));
    }
}
