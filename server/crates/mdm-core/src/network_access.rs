// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Company Wi-Fi on Android (docs/contracts/v1.md §54): what an enterprise network in
//! `android.wifi@1` must hold, which devices need a network certificate, and the wire types of
//! `/device/v1/network-certificate`. The agent's reading of the same block: Java
//! `core/EnterpriseWifi`.

use crate::android_privacy::is_personal;
use crate::policy::{Scope, Setting};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const WIFI: &str = "android.wifi";
/// How long a network certificate is valid unless the setting says otherwise.
pub const DEFAULT_DAYS: i64 = 365;
pub const MIN_DAYS: i64 = 30;
pub const MAX_DAYS: i64 = 825;

/// `POST /device/v1/network-certificate`: only the key of the request is used.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkCertificateRequest {
    /// PKCS#10, PEM or base64 DER.
    pub csr: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkCertificateResponse {
    /// The certificate, then the CA that issued it (PEM).
    pub certificate_chain: Vec<String>,
    pub sha256: String,
    /// The issuing CA's certificate, as [`NetworkCertificateStatus::issuer_sha256`] names it.
    pub issuer_sha256: String,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
}

/// `GET /device/v1/network-certificate`: whether the device should ask for a new one.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkCertificateStatus {
    /// The CA that issues now; null while the installation has none.
    pub issuer_sha256: Option<String>,
    /// The device's current certificate; null when it has none that is still accepted.
    pub certificate_sha256: Option<String>,
}

fn is_enterprise(value: &Value) -> bool {
    value.pointer("/WiFi/Security").and_then(Value::as_str) == Some("WPA-EAP")
}

/// Whether an `android.wifi` value signs in with a certificate MyDM issues.
pub fn is_eap_tls(value: &Value) -> bool {
    is_enterprise(value)
        && value.pointer("/WiFi/EAP/Outer").and_then(Value::as_str) == Some("EAP-TLS")
}

/// How long the certificates of a device with these merged settings are valid, or `None` when it
/// has no network that needs one. Where networks differ, the shortest time counts.
pub fn certificate_days(settings: &[Setting], mode: Option<&str>) -> Option<i64> {
    settings
        .iter()
        .filter(|s| s.type_name() == WIFI && s.major() == Some(1) && is_eap_tls(&s.value))
        // As the phone places it (Java `ManagementMode.place`).
        .filter(|s| match s.scope {
            Scope::Device => true,
            Scope::WorkProfile => {
                matches!(mode, Some("byod_work_profile" | "cope_work_profile"))
            }
            _ => false,
        })
        .filter(|s| !is_personal(mode) || s.value["allowOnPersonalDevices"] == Value::Bool(true))
        .map(|s| {
            s.value
                .pointer("/mdm/certificate_days")
                .and_then(Value::as_i64)
                .unwrap_or(DEFAULT_DAYS)
                .clamp(MIN_DAYS, MAX_DAYS)
        })
        .min()
}

/// What stops an `android.wifi` value from being published: an enterprise network that doesn't say
/// whom to trust would hand its credentials to any access point with the same name.
pub fn problem(value: &Value) -> Option<String> {
    if !is_enterprise(value) {
        return None;
    }
    let Some(eap) = value.pointer("/WiFi/EAP").and_then(Value::as_object) else {
        return Some("an enterprise network needs its sign-in (EAP)".into());
    };
    let text = |k: &str| eap.get(k).and_then(Value::as_str).unwrap_or("").trim();
    let outer = text("Outer");
    if !matches!(outer, "EAP-TLS" | "PEAP" | "EAP-TTLS") {
        return Some("choose EAP-TLS, PEAP or EAP-TTLS as the EAP method".into());
    }
    if eap
        .get("ServerCAPEMs")
        .and_then(Value::as_array)
        .is_none_or(|a| a.is_empty())
    {
        return Some("the RADIUS server's CA is required".into());
    }
    if text("DomainSuffixMatch").is_empty() {
        return Some("the RADIUS server's name is required".into());
    }
    if outer != "EAP-TLS" {
        if text("Identity").is_empty() || text("Password").is_empty() {
            return Some(format!("{outer} needs a user name and a password"));
        }
        if outer == "PEAP" && text("Inner") == "PAP" {
            return Some("PEAP works with MSCHAPv2 only".into());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn wifi(scope: Scope, value: Value) -> Setting {
        Setting {
            setting_type: "android.wifi@1".into(),
            id: "w".into(),
            platforms: vec![],
            scope,
            value,
        }
    }

    fn tls() -> Value {
        json!({"GUID": "w", "Type": "WiFi", "WiFi": {"SSID": "Office", "Security": "WPA-EAP",
            "EAP": {"Outer": "EAP-TLS", "ServerCAPEMs": ["AA=="], "DomainSuffixMatch": "radius.example.org"}}})
    }

    #[test]
    fn an_enterprise_network_names_whom_it_trusts() {
        assert_eq!(problem(&tls()), None);
        let open = json!({"WiFi": {"SSID": "x", "Security": "None"}});
        assert_eq!(problem(&open), None);
        assert!(problem(&json!({"WiFi": {"SSID": "x", "Security": "WPA-EAP"}})).is_some());
        for gone in ["Outer", "ServerCAPEMs", "DomainSuffixMatch"] {
            let mut v = tls();
            v["WiFi"]["EAP"].as_object_mut().unwrap().remove(gone);
            assert!(problem(&v).is_some(), "{gone}");
        }
        let mut v = tls();
        v["WiFi"]["EAP"]["Outer"] = json!("PEAP");
        assert!(problem(&v).unwrap().contains("password"));
        v["WiFi"]["EAP"]["Identity"] = json!("alice");
        v["WiFi"]["EAP"]["Password"] = json!("pw");
        assert_eq!(problem(&v), None);
        v["WiFi"]["EAP"]["Inner"] = json!("PAP");
        assert!(problem(&v).is_some());
        v["WiFi"]["EAP"]["Outer"] = json!("EAP-TTLS");
        assert_eq!(problem(&v), None);
    }

    #[test]
    fn only_devices_that_join_with_a_certificate_get_one() {
        let full = Some("fully_managed");
        let byod = Some("byod_work_profile");
        let cope = Some("cope_work_profile");
        let days = |scope, v: &Value, mode| certificate_days(&[wifi(scope, v.clone())], mode);
        let mut opted = tls();
        opted["allowOnPersonalDevices"] = json!(true);
        assert_eq!(certificate_days(&[], full), None);
        assert_eq!(days(Scope::Device, &tls(), full), Some(365));
        assert_eq!(days(Scope::Device, &tls(), None), Some(365));
        assert_eq!(days(Scope::Device, &tls(), byod), None);
        assert_eq!(days(Scope::Device, &opted, byod), Some(365));
        assert_eq!(days(Scope::Personal, &tls(), full), None);
        assert_eq!(days(Scope::WorkProfile, &tls(), full), None);
        assert_eq!(days(Scope::WorkProfile, &tls(), cope), Some(365));
        // A network of the next major, or one with a password, needs none.
        let mut next = wifi(Scope::Device, tls());
        next.setting_type = "android.wifi@2".into();
        assert_eq!(certificate_days(&[next], full), None);
        let mut peap = tls();
        peap["WiFi"]["EAP"]["Outer"] = json!("PEAP");
        assert_eq!(days(Scope::Device, &peap, full), None);
        let mut short = tls();
        short["mdm"] = json!({"certificate_days": 5});
        let both = [wifi(Scope::Device, tls()), wifi(Scope::Device, short)];
        assert_eq!(certificate_days(&both, full), Some(30));
    }
}
