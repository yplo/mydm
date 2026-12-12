// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Roaming, metered networks and the user's pause (docs/contracts/v1.md §45;
//! docs/design/roaming-metered-networks-and-user-pause.md): the inventory section `downloads`
//! and the report events of a pause. The decisions themselves are made on the device
//! (Java `core/DownloadRules`); the server only shows what the device reports.
//!
//! Devices that don't send the section show nothing (rule 5): no section means "not reported",
//! never "nothing held back".

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Inventory section: the network the device is on, a pause the person started and what waits.
pub const SECTION: &str = "downloads";
/// Setting type of the rules (Android only for now).
pub const SETTING_TYPE: &str = "mdm.download_rules";
/// Report events: a pause started (`data.until`, `data.who` = `user`) and ended (`data.who` =
/// `user` when the person tapped Resume, `expired` when its time ran out).
pub const EVENT_PAUSE_STARTED: &str = "download_pause_started";
pub const EVENT_PAUSE_ENDED: &str = "download_pause_ended";
/// Most held-back items kept per report.
pub const MAX_HELD: usize = 500;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Network {
    #[serde(default)]
    pub roaming: bool,
    #[serde(default)]
    pub metered: bool,
}

/// What a held-back download is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HeldKind {
    App,
    Agent,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Held {
    pub kind: HeldKind,
    /// Package name for an app, the version for the agent.
    pub id: String,
    /// Size in bytes, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Downloads {
    /// Absent on personal phones: the server drops it (`android_privacy`), since roaming says
    /// the person is abroad.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<Network>,
    /// End of a pause the person started (RFC 3339), while it runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pause_until: Option<String>,
    #[serde(default)]
    pub held: Vec<Held>,
}

/// Check and normalise the section: the held list is bounded, sorted and without duplicates,
/// ids are trimmed to 200 characters, a pause end must be a time.
pub fn parse(value: &Value) -> Result<Downloads, String> {
    let mut d: Downloads =
        serde_json::from_value(value.clone()).map_err(|e| format!("section `{SECTION}`: {e}"))?;
    if let Some(p) = &d.pause_until {
        if chrono::DateTime::parse_from_rfc3339(p).is_err() {
            return Err(format!(
                "section `{SECTION}`: `pause_until` must be an RFC 3339 time"
            ));
        }
    }
    if d.held.len() > MAX_HELD {
        return Err(format!(
            "section `{SECTION}`: at most {MAX_HELD} held items"
        ));
    }
    for h in &mut d.held {
        h.id = h.id.chars().take(200).collect();
    }
    d.held
        .sort_by(|a, b| (a.kind as u8, &a.id).cmp(&(b.kind as u8, &b.id)));
    d.held.dedup_by(|a, b| a.kind == b.kind && a.id == b.id);
    Ok(d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_and_normalises() {
        let d = parse(&json!({
            "network": {"roaming": true, "metered": false},
            "pause_until": "2026-12-12T10:00:00Z",
            "held": [
                {"kind": "app", "id": "org.example.b", "bytes": 10},
                {"kind": "app", "id": "org.example.a"},
                {"kind": "app", "id": "org.example.a"},
                {"kind": "agent", "id": "26.12.10"},
                {"kind": "firmware", "id": "x"}
            ],
            "later": 1
        }))
        .unwrap();
        assert_eq!(
            d.network,
            Some(Network {
                roaming: true,
                metered: false
            })
        );
        assert_eq!(d.held.len(), 4);
        assert_eq!(d.held[0].id, "org.example.a");
        assert_eq!(d.held[3].kind, HeldKind::Unknown);
    }

    #[test]
    fn refuses_bad_values() {
        assert!(parse(&json!({"pause_until": "tomorrow"})).is_err());
        assert!(parse(&json!({"held": "lots"})).is_err());
        let many: Vec<Value> = (0..=MAX_HELD)
            .map(|i| json!({"kind": "app", "id": format!("p{i}")}))
            .collect();
        assert!(parse(&json!({ "held": many })).is_err());
        // An empty section is fine: nothing waits.
        assert_eq!(parse(&json!({})).unwrap(), Downloads::default());
    }
}
