// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The signed discovery document (docs/contracts/v1.md §8;
//! docs/design/versioned-apis-and-backward-compatibility.md "Discovery").
//!
//! Once a day the agent reads `GET /device/discovery` with its credential and uses only the
//! signed copy, verified against the trust store it holds (command key, both algorithms, recent
//! `server_time`). An older server sends no signed copy: the agent then carries on as before and
//! asks again the next day. What it learns: the device API majors the server serves, and whether
//! the one this agent speaks is deprecated, which the agent reports as a problem so the console
//! shows it before the sunset date.

use crate::net::Client;
use anyhow::{bail, Result};
use chrono::{DateTime, Utc};
use mdm_core::envelope::TrustStore;
use mdm_core::versions::{negotiate, DiscoveryDocument, VersionStatus};

/// Device API majors this agent speaks, newest first (also sent in `Mdm-Agent-Version`).
pub const DEVICE_API: &[u32] = &[1];

/// What the agent keeps from a verified discovery document.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Learned {
    /// Device API majors the server serves.
    pub offered: Vec<u32>,
    /// A problem to report (the agent's version is deprecated or not offered at all).
    pub warning: Option<String>,
}

/// Read and verify the signed discovery document.
pub async fn check(client: &Client, trust: &TrustStore, now: DateTime<Utc>) -> Result<Learned> {
    let doc: DiscoveryDocument = client.get("/device/discovery", None).await?.ok()?.json()?;
    if trust.manifest.is_none() {
        bail!("no key manifest held yet");
    }
    let signed = doc.open_signed(trust, now)?;
    Ok(learn(&signed))
}

/// What a verified document says for this agent.
pub fn learn(doc: &DiscoveryDocument) -> Learned {
    let offered: Vec<u32> = doc.device_api.versions.iter().map(|v| v.version).collect();
    let warning = match negotiate(DEVICE_API, &doc.device_api) {
        None => Some(format!(
            "the server no longer serves a device API this agent speaks (it serves {offered:?}); update the agent"
        )),
        Some(v) => doc
            .device_api
            .versions
            .iter()
            .find(|i| i.version == v && i.status == VersionStatus::Deprecated)
            .map(|i| {
                format!(
                    "the server will stop serving device API v{v}{}; update the agent",
                    i.sunset
                        .as_deref()
                        .map(|s| format!(" on {s}"))
                        .unwrap_or_default()
                )
            }),
    };
    Learned { offered, warning }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mdm_core::versions::versions_response;

    fn doc(versions: &[u32], deprecated: &[(u32, &str)]) -> DiscoveryDocument {
        serde_json::from_value(serde_json::json!({
            "format": "discovery@1",
            "server_time": "2026-12-06T00:00:00Z",
            "device_api": versions_response("/device", versions, deprecated),
            "mqtt_topic_versions": [1],
            "envelope_formats": ["envelope@1"],
        }))
        .unwrap()
    }

    #[test]
    fn warns_before_our_version_goes() {
        assert_eq!(
            learn(&doc(&[1], &[])),
            Learned {
                offered: vec![1],
                warning: None
            }
        );
        let l = learn(&doc(&[2, 1], &[(1, "2028-06-30")]));
        assert_eq!(l.offered, vec![2, 1]);
        assert!(l.warning.unwrap().contains("v1 on 2028-06-30"));
        assert!(learn(&doc(&[2], &[]))
            .warning
            .unwrap()
            .contains("no longer"));
    }
}
