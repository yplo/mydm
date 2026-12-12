// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Location and lost mode (docs/contracts/v1.md §42): the wire types of
//! `POST /device/v1/locations`, their checks, the parameters of `start_lost_mode`, and which
//! management modes may report. Shared by the server and the agents.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Setting type that turns reporting on (§42.1).
pub const SETTING: &str = "mdm.location@1";
/// Capabilities in the `mdm` inventory section (§42.3).
pub const CAP_LOCATION: &str = "location";
pub const CAP_LOST_MODE: &str = "lost_mode";
/// At most this many reports per call.
pub const MAX_PER_CALL: usize = 500;
/// The agent keeps at most this many unsent reports (oldest dropped first).
pub const MAX_QUEUED: usize = 2000;

pub const TRIGGERS: &[&str] = &[
    "scheduled",
    "movement",
    "network_change",
    "shutdown",
    "last_gasp",
    "lost_mode",
    "command",
    "boot",
];
pub const SOURCES: &[&str] = &["gps", "network", "fused", "cached", "none"];

/// Wi-Fi seen when a report was made: the connected network and the visible BSSIDs.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Wifi {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bssid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssid: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub visible: Vec<String>,
}

/// One report. Everything but `at` and `trigger` is optional (a Wi-Fi-only report is valid).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Location {
    pub at: DateTime<Utc>,
    pub trigger: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lat: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lon: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accuracy_m: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub altitude_m: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wifi: Option<Wifi>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub battery_percent: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_id: Option<Uuid>,
}

/// `POST /device/v1/locations`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocationsRequest {
    pub locations: Vec<Location>,
}

/// Answer: how many reports were new.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocationsResponse {
    pub accepted: usize,
}

fn mac_ok(s: &str) -> bool {
    let parts: Vec<&str> = s.split(':').collect();
    parts.len() == 6
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit()))
}

/// A BSSID as stored and matched: lower case.
pub fn normalise_bssid(s: &str) -> Option<String> {
    let s = s.trim().to_ascii_lowercase();
    mac_ok(&s).then_some(s)
}

/// Check one report; an unknown trigger or source is refused (agents send only the listed ones).
pub fn check(l: &Location, now: DateTime<Utc>) -> Result<(), String> {
    if !TRIGGERS.contains(&l.trigger.as_str()) {
        return Err(format!("unknown trigger `{}`", l.trigger));
    }
    if let Some(s) = &l.source {
        if !SOURCES.contains(&s.as_str()) {
            return Err(format!("unknown source `{s}`"));
        }
    }
    match (l.lat, l.lon) {
        (Some(lat), Some(lon)) => {
            if !(-90.0..=90.0).contains(&lat) || !(-180.0..=180.0).contains(&lon) {
                return Err("`lat` must be -90..90 and `lon` -180..180".into());
            }
        }
        (None, None) => {}
        _ => return Err("`lat` and `lon` come together".into()),
    }
    if l.accuracy_m
        .is_some_and(|a| !(0.0..=1_000_000.0).contains(&a))
    {
        return Err("`accuracy_m` out of range".into());
    }
    if l.altitude_m
        .is_some_and(|a| !(-20_000.0..=100_000.0).contains(&a))
    {
        return Err("`altitude_m` out of range".into());
    }
    if l.battery_percent.is_some_and(|b| !(0..=100).contains(&b)) {
        return Err("`battery_percent` must be 0-100".into());
    }
    if l.at > now + chrono::Duration::days(1) {
        return Err("`at` is in the future".into());
    }
    if let Some(w) = &l.wifi {
        if w.bssid
            .as_deref()
            .is_some_and(|b| normalise_bssid(b).is_none())
        {
            return Err("`wifi.bssid` must be a MAC address".into());
        }
        if w.ssid.as_deref().is_some_and(|s| s.len() > 64) {
            return Err("`wifi.ssid` is too long".into());
        }
        if w.visible.len() > 64 || w.visible.iter().any(|b| normalise_bssid(b).is_none()) {
            return Err("`wifi.visible` holds at most 64 MAC addresses".into());
        }
    }
    Ok(())
}

/// Check a whole request.
pub fn check_request(r: &LocationsRequest, now: DateTime<Utc>) -> Result<(), String> {
    if r.locations.len() > MAX_PER_CALL {
        return Err(format!("at most {MAX_PER_CALL} locations per call"));
    }
    for (i, l) in r.locations.iter().enumerate() {
        check(l, now).map_err(|e| format!("locations[{i}]: {e}"))?;
    }
    Ok(())
}

/// Whether a device in this Android management mode may report its location (§42.1): fully
/// managed (and desktops, no mode) always; a company-owned work profile only in lost mode; a
/// personal phone never.
pub fn reporting_allowed(mode: Option<&str>, lost_mode: bool) -> bool {
    match mode {
        Some(crate::android_privacy::BYOD) => false,
        Some(crate::android_privacy::COPE) => lost_mode,
        _ => true,
    }
}

/// Check `start_lost_mode` parameters (§42.2).
pub fn check_lost_mode_params(p: &serde_json::Value) -> Result<(), String> {
    let msg = p.get("message").and_then(|m| m.as_str()).unwrap_or("");
    let n = msg.trim().chars().count();
    if n == 0 || n > 200 {
        return Err("`params.message` must be 1-200 characters".into());
    }
    if let Some(phone) = p.get("phone") {
        let ok = phone.as_str().is_some_and(|s| {
            !s.is_empty()
                && s.len() <= 32
                && s.chars().all(|c| c.is_ascii_digit() || " +-()".contains(c))
        });
        if !ok {
            return Err("`params.phone` holds digits, spaces and + - ( ), at most 32".into());
        }
    }
    if let Some(f) = p.get("footnote") {
        if !f.as_str().is_some_and(|s| s.chars().count() <= 200) {
            return Err("`params.footnote` is at most 200 characters".into());
        }
    }
    if p.get("play_sound").is_some_and(|v| !v.is_boolean()) {
        return Err("`params.play_sound` must be true or false".into());
    }
    if let Some(w) = p.get("wipe_after_hours") {
        if !w.as_i64().is_some_and(|h| (0..=720).contains(&h)) {
            return Err("`params.wipe_after_hours` must be 0-720".into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn at() -> DateTime<Utc> {
        "2026-12-03T09:00:00Z".parse().unwrap()
    }

    fn base() -> Location {
        serde_json::from_value(json!({"at": "2026-12-03T09:00:00Z", "trigger": "scheduled"}))
            .unwrap()
    }

    #[test]
    fn wifi_only_report_is_valid_and_bad_ones_are_refused() {
        let mut l = base();
        l.wifi = Some(Wifi {
            bssid: Some("AA:BB:CC:DD:EE:FF".into()),
            ssid: Some("Warehouse".into()),
            visible: vec![],
        });
        assert!(check(&l, at()).is_ok());
        let mut bad = base();
        bad.lat = Some(1.0);
        assert!(check(&bad, at()).is_err(), "lat without lon");
        let mut bad = base();
        bad.trigger = "whenever".into();
        assert!(check(&bad, at()).is_err());
        let mut bad = base();
        bad.wifi = Some(Wifi {
            bssid: Some("nope".into()),
            ..Default::default()
        });
        assert!(check(&bad, at()).is_err());
        assert_eq!(
            normalise_bssid(" AA:bb:CC:dd:EE:ff ").as_deref(),
            Some("aa:bb:cc:dd:ee:ff")
        );
    }

    #[test]
    fn modes_and_lost_mode_params() {
        assert!(reporting_allowed(None, false));
        assert!(reporting_allowed(Some("fully_managed"), false));
        assert!(!reporting_allowed(Some("cope_work_profile"), false));
        assert!(reporting_allowed(Some("cope_work_profile"), true));
        assert!(!reporting_allowed(Some("byod_work_profile"), true));
        assert!(check_lost_mode_params(
            &json!({"message": "Please call IT", "phone": "+65 6123 4567"})
        )
        .is_ok());
        assert!(check_lost_mode_params(&json!({})).is_err());
        assert!(check_lost_mode_params(&json!({"message": "x", "phone": "call me"})).is_err());
        assert!(check_lost_mode_params(&json!({"message": "x", "wipe_after_hours": 721})).is_err());
    }
}
