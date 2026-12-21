// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Security tools inventory (PLAN.md, Device inventory and change history: "Security tools"):
//! the anti-malware, EDR, SIEM/log agents, vulnerability scanners and NAC clients a device runs,
//! whether each is running, and how fresh its signatures are.
//!
//! Agents report them as the inventory section `security_tools`: a list of [`SecurityTool`]
//! keyed by `product_key`, normalised and diffed like the apps list. Products come from the
//! shared catalog `schema/inventory/security-tools.json` (Windows service names, systemd units,
//! Linux packages, Android packages, Windows Security Center names); anything registered in
//! Windows Security Center that the catalog doesn't know is still reported, under a `wsc:` key.
//!
//! Compatibility (owner rule, AGENTS.md rule 5): agents older than this section never send it.
//! A device without the section is [`Coverage::NotReported`], which is never treated as missing
//! protection or non-compliance.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::OnceLock;

/// The inventory section name.
pub const SECTION: &str = "security_tools";
/// At most this many products per device.
pub const MAX_TOOLS: usize = 200;
/// Signatures older than this many days count as stale unless the caller picks another limit.
pub const DEFAULT_STALE_DAYS: i64 = 7;

/// What a product does. Wire values are strings so a newer agent's category survives an older
/// server unchanged; [`Category::parse`] maps anything unknown to [`Category::Unknown`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Category {
    Antimalware,
    Edr,
    Siem,
    Nac,
    Vulnerability,
    Firewall,
    Unknown,
}

impl Category {
    pub const ALL: &'static [Category] = &[
        Category::Antimalware,
        Category::Edr,
        Category::Siem,
        Category::Nac,
        Category::Vulnerability,
        Category::Firewall,
    ];

    pub fn parse(s: &str) -> Category {
        match s {
            "antimalware" => Category::Antimalware,
            "edr" => Category::Edr,
            "siem" => Category::Siem,
            "nac" => Category::Nac,
            "vulnerability" => Category::Vulnerability,
            "firewall" => Category::Firewall,
            _ => Category::Unknown,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Category::Antimalware => "antimalware",
            Category::Edr => "edr",
            Category::Siem => "siem",
            Category::Nac => "nac",
            Category::Vulnerability => "vulnerability",
            Category::Firewall => "firewall",
            Category::Unknown => "unknown",
        }
    }
}

/// Signature (definition) state as the product reports it. Every field is optional: many
/// products don't expose their definitions to anyone but their own console.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Signatures {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// When the definitions were last updated (device clock).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<DateTime<Utc>>,
    /// The product's own verdict (Windows Security Center, `mdatp health`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub up_to_date: Option<bool>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl Signatures {
    pub fn is_empty(&self) -> bool {
        self.version.is_none()
            && self.updated_at.is_none()
            && self.up_to_date.is_none()
            && self.extra.is_empty()
    }
}

/// One security product found on a device.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SecurityTool {
    /// Catalog key (`crowdstrike-falcon`), or `wsc:<name>` for an unknown product that
    /// registered with Windows Security Center.
    pub product_key: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    /// [`Category`] values as strings.
    #[serde(default)]
    pub categories: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Its service or process is running. `None`: the platform doesn't tell (Android).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub running: Option<bool>,
    /// Protection switched on (real-time protection, Security Center "on").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signatures: Option<Signatures>,
    /// Where the agent found it: `security_center`, `defender`, `service`, `package`, `app`, ….
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<String>,
    /// Anything else the platform reports (Defender running mode, tamper protection, …).
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl SecurityTool {
    pub fn has(&self, c: Category) -> bool {
        self.categories.iter().any(|s| Category::parse(s) == c)
    }

    /// Whole days since the signatures were updated, if the product said when.
    pub fn signature_age_days(&self, now: DateTime<Utc>) -> Option<i64> {
        let at = self.signatures.as_ref()?.updated_at?;
        Some((now - at).num_days().max(0))
    }

    pub fn signature_state(&self, now: DateTime<Utc>, stale_days: i64) -> SignatureState {
        let Some(sig) = &self.signatures else {
            return SignatureState::Unknown;
        };
        if sig.up_to_date == Some(false) {
            return SignatureState::Stale;
        }
        if let Some(age) = self.signature_age_days(now) {
            return if age > stale_days {
                SignatureState::Stale
            } else {
                SignatureState::Current
            };
        }
        match sig.up_to_date {
            Some(true) => SignatureState::Current,
            _ => SignatureState::Unknown,
        }
    }
}

/// Whether a product protects the device now, as Windows Security Center tells it. Reported in the
/// optional field `protection` beside `enabled`, which is true only for [`Protection::On`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Protection {
    Off,
    /// The subscription or trial ended: the product no longer protects.
    Expired,
    /// Paused by the person for a while.
    Snoozed,
    On,
}

impl Protection {
    /// `productState` of `root/SecurityCenter2`: the second hexadecimal digit pair starts with the
    /// state (0 off, 1 on, 2 snoozed, 3 expired: `WSC_SECURITY_PRODUCT_STATE` in another order).
    /// A value Windows adds later is never taken for protection.
    pub fn from_product_state(state: i64) -> Protection {
        match (state >> 12) & 0xf {
            1 => Protection::On,
            2 => Protection::Snoozed,
            3 => Protection::Expired,
            _ => Protection::Off,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Protection::Off => "off",
            Protection::Expired => "expired",
            Protection::Snoozed => "snoozed",
            Protection::On => "on",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureState {
    Current,
    Stale,
    /// The product doesn't expose its definitions.
    Unknown,
}

/// Whether a device has a running product of some category, from its `security_tools` section.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Coverage {
    /// At least one product of the category is running (or, on Android, installed).
    Protected,
    /// The device reported the section and has no running product of the category.
    Missing,
    /// The agent doesn't report security tools (older agent, or the last agent for an older
    /// OS). Never counts as missing or non-compliant.
    NotReported,
}

impl Coverage {
    pub fn of(section: Option<&[SecurityTool]>, c: Category) -> Coverage {
        let Some(tools) = section else {
            return Coverage::NotReported;
        };
        if tools
            .iter()
            .any(|t| t.has(c) && t.running != Some(false) && t.enabled != Some(false))
        {
            Coverage::Protected
        } else {
            Coverage::Missing
        }
    }
}

/// Parse a `security_tools` section: last entry wins per `product_key`, sorted by key,
/// categories de-duplicated and sorted, so the same state always hashes the same.
pub fn parse_tools(value: &Value) -> Result<Vec<SecurityTool>, String> {
    let list: Vec<SecurityTool> = serde_json::from_value(value.clone())
        .map_err(|e| format!("section `{SECTION}` must be a list of products: {e}"))?;
    if list.len() > MAX_TOOLS {
        return Err(format!(
            "section `{SECTION}` has more than {MAX_TOOLS} entries"
        ));
    }
    let mut by_key = BTreeMap::new();
    for mut t in list {
        if t.product_key.trim().is_empty() || t.product_key.len() > 200 {
            return Err("every security product needs a `product_key` of 1 to 200 bytes".into());
        }
        t.categories.sort();
        t.categories.dedup();
        t.sources.sort();
        t.sources.dedup();
        if t.signatures.as_ref().is_some_and(Signatures::is_empty) {
            t.signatures = None;
        }
        by_key.insert(t.product_key.clone(), t);
    }
    Ok(by_key.into_values().collect())
}

/// One catalog entry (`schema/inventory/security-tools.json`).
#[derive(Debug, Clone, Deserialize)]
pub struct CatalogProduct {
    pub key: String,
    pub name: String,
    #[serde(default)]
    pub vendor: Option<String>,
    #[serde(default)]
    pub categories: Vec<String>,
    #[serde(default)]
    pub windows_services: Vec<String>,
    #[serde(default)]
    pub linux_units: Vec<String>,
    #[serde(default)]
    pub linux_packages: Vec<String>,
    #[serde(default)]
    pub android_packages: Vec<String>,
    #[serde(default)]
    pub wsc_names: Vec<String>,
    /// Report the product only while one of its services runs (a service the OS ships on every
    /// machine, such as Defender for Endpoint's `Sense`).
    #[serde(default)]
    pub only_when_running: bool,
}

impl CatalogProduct {
    /// A report entry for this product with nothing observed yet.
    pub fn tool(&self) -> SecurityTool {
        SecurityTool {
            product_key: self.key.clone(),
            name: self.name.clone(),
            vendor: self.vendor.clone(),
            categories: self.categories.clone(),
            version: None,
            running: None,
            enabled: None,
            signatures: None,
            sources: vec![],
            extra: BTreeMap::new(),
        }
    }

    /// A Security Center display name contains one of `wsc_names` as whole words
    /// ("ESET Security" matches `ESET`, "Preset Shield" does not).
    pub fn matches_wsc(&self, display_name: &str) -> bool {
        self.wsc_match(display_name).is_some()
    }

    /// The length of the longest of `wsc_names` found in the display name.
    fn wsc_match(&self, display_name: &str) -> Option<usize> {
        let d = display_name.to_ascii_lowercase();
        self.wsc_names
            .iter()
            .map(|n| n.to_ascii_lowercase())
            .filter(|n| {
                d.match_indices(n.as_str()).any(|(i, _)| {
                    let before = d[..i].chars().next_back();
                    let after = d[i + n.len()..].chars().next();
                    !before.is_some_and(|c| c.is_ascii_alphanumeric())
                        && !after.is_some_and(|c| c.is_ascii_alphanumeric())
                })
            })
            .map(|n| n.len())
            .max()
    }
}

impl Catalog {
    /// The product a Security Center display name belongs to. The longest name wins, so a vendor's
    /// business product ("McAfee Endpoint Security") isn't taken for its home product ("McAfee").
    pub fn by_wsc_name(&self, display_name: &str) -> Option<&CatalogProduct> {
        let mut best: Option<(usize, &CatalogProduct)> = None;
        for p in &self.products {
            if let Some(n) = p.wsc_match(display_name) {
                if best.is_none_or(|(b, _)| n > b) {
                    best = Some((n, p));
                }
            }
        }
        best.map(|(_, p)| p)
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct Catalog {
    pub format: String,
    pub products: Vec<CatalogProduct>,
}

pub const CATALOG_JSON: &str = include_str!("../../../../schema/inventory/security-tools.json");

/// The built-in catalog.
pub fn catalog() -> &'static Catalog {
    static C: OnceLock<Catalog> = OnceLock::new();
    C.get_or_init(|| serde_json::from_str(CATALOG_JSON).expect("security tools catalog parses"))
}

/// Case-insensitive name match; a trailing `*` matches any suffix.
pub fn name_matches(pattern: &str, name: &str) -> bool {
    let (p, n) = (pattern.to_ascii_lowercase(), name.to_ascii_lowercase());
    match p.strip_suffix('*') {
        Some(prefix) => n.starts_with(prefix),
        None => p == n,
    }
}

/// A `wsc:` key for a Security Center product the catalog doesn't know.
pub fn wsc_key(display_name: &str) -> String {
    let slug: String = display_name
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let slug = slug
        .split('-')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("-");
    format!("wsc:{}", &slug[..slug.len().min(100)])
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;
    use serde_json::json;

    #[test]
    fn catalog_is_valid() {
        let c = catalog();
        assert_eq!(c.format, "security_tools_catalog@1");
        let mut keys = std::collections::BTreeSet::new();
        for p in &c.products {
            assert!(keys.insert(p.key.clone()), "duplicate key {}", p.key);
            assert!(!p.categories.is_empty(), "{} has no category", p.key);
            for cat in &p.categories {
                assert_ne!(Category::parse(cat), Category::Unknown, "{}: {cat}", p.key);
            }
        }
        assert!(c.products.iter().any(|p| p.key == "microsoft-defender"));
    }

    #[test]
    fn security_center_names_match_whole_words() {
        let eset = catalog()
            .products
            .iter()
            .find(|p| p.key == "eset-endpoint")
            .unwrap();
        assert!(eset.matches_wsc("ESET Security"));
        assert!(!eset.matches_wsc("Preset Shield"));
        let cs = catalog()
            .products
            .iter()
            .find(|p| p.key == "crowdstrike-falcon")
            .unwrap();
        assert!(cs.matches_wsc("CrowdStrike Falcon Sensor"));
        assert!(!cs.matches_wsc("Windows Defender"));
    }

    #[test]
    fn home_and_business_products_are_told_apart() {
        let key = |n: &str| catalog().by_wsc_name(n).map(|p| p.key.as_str());
        assert_eq!(key("McAfee"), Some("mcafee-home"));
        assert_eq!(key("McAfee Endpoint Security"), Some("trellix-endpoint"));
        assert_eq!(key("Kaspersky Free"), Some("kaspersky-home"));
        assert_eq!(
            key("Kaspersky Endpoint Security for Windows"),
            Some("kaspersky-endpoint")
        );
        assert_eq!(key("Norton 360"), Some("norton"));
        assert_eq!(key("Avast Antivirus"), Some("avast"));
        // Bitdefender's home product, seen on Windows 11 (21 Dec 2026), isn't GravityZone.
        assert_eq!(key("Bitdefender Antivirus"), Some("bitdefender"));
        assert_eq!(
            key("Bitdefender Endpoint Security Tools Antimalware"),
            Some("bitdefender-gravityzone")
        );
        assert_eq!(key("AVG Antivirus"), Some("avg"));
        assert_eq!(key("Contoso Shield"), None);
    }

    #[test]
    fn only_on_is_protection() {
        for (state, want) in [
            (0x061100, Protection::On),
            (0x041010, Protection::On),
            (0x060100, Protection::Off),
            (0x062100, Protection::Snoozed),
            (0x063100, Protection::Expired),
            (0x067000, Protection::Off),
        ] {
            assert_eq!(Protection::from_product_state(state), want, "{state:#x}");
        }
    }

    #[test]
    fn wildcards_and_case() {
        assert!(name_matches("AVP*", "AVP.KES.12.1"));
        assert!(name_matches("windefend", "WinDefend"));
        assert!(!name_matches("Sense", "SenseNdr"));
        assert_eq!(wsc_key("Some AV 2026 (x64)"), "wsc:some-av-2026-x64");
    }

    #[test]
    fn parse_sorts_and_keeps_unknown_fields() {
        let v = json!([
            {"product_key": "z", "name": "Z", "categories": ["siem", "siem"], "future": 1},
            {"product_key": "a", "name": "A", "categories": ["dlp", "antimalware"], "signatures": {}}
        ]);
        let t = parse_tools(&v).unwrap();
        assert_eq!(t[0].product_key, "a");
        assert_eq!(t[0].categories, vec!["antimalware", "dlp"]);
        assert!(t[0].signatures.is_none());
        assert!(t[0].has(Category::Antimalware));
        assert_eq!(t[1].categories, vec!["siem"]);
        assert_eq!(t[1].extra["future"], 1);
        assert!(parse_tools(&json!([{"product_key": "", "name": "x"}])).is_err());
        assert!(parse_tools(&json!({"product_key": "x"})).is_err());
    }

    #[test]
    fn signature_freshness() {
        let now = Utc::now();
        let mut t = catalog().products[0].tool();
        assert_eq!(t.signature_state(now, 7), SignatureState::Unknown);
        t.signatures = Some(Signatures {
            updated_at: Some(now - Duration::days(2)),
            ..Default::default()
        });
        assert_eq!(t.signature_age_days(now), Some(2));
        assert_eq!(t.signature_state(now, 7), SignatureState::Current);
        assert_eq!(t.signature_state(now, 1), SignatureState::Stale);
        // The product's own "out of date" wins over a recent timestamp.
        t.signatures.as_mut().unwrap().up_to_date = Some(false);
        assert_eq!(t.signature_state(now, 7), SignatureState::Stale);
        t.signatures = Some(Signatures {
            up_to_date: Some(true),
            ..Default::default()
        });
        assert_eq!(t.signature_state(now, 7), SignatureState::Current);
    }

    #[test]
    fn coverage_never_blames_old_agents() {
        assert_eq!(
            Coverage::of(None, Category::Antimalware),
            Coverage::NotReported
        );
        assert_eq!(
            Coverage::of(Some(&[]), Category::Antimalware),
            Coverage::Missing
        );
        let mut t = catalog().products[0].tool();
        t.running = Some(true);
        assert_eq!(
            Coverage::of(Some(&[t.clone()]), Category::Antimalware),
            Coverage::Protected
        );
        assert_eq!(
            Coverage::of(Some(&[t.clone()]), Category::Nac),
            Coverage::Missing
        );
        t.enabled = Some(false);
        assert_eq!(
            Coverage::of(Some(&[t]), Category::Antimalware),
            Coverage::Missing
        );
    }
}
