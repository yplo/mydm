// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The full-screen app store on devices (PLAN.md, "App lifecycle and internal app store":
//! company app store; "Optional settings view and app store (Windows and Linux)").
//!
//! Two parts share these types:
//!
//! - **The store itself** lists what the signed policy offers (`desktop.store_app@1` and optional
//!   drivers on Windows and Linux, `AVAILABLE` apps on Android), installed or not, one page at a
//!   time, filtered by a search, a category and a state. The agent answers it from the policy it
//!   holds, so it works offline and stays quick with thousands of apps: the user's app asks for
//!   a page (`agent_local@1` `store_list`), never the whole list.
//! - **Unapproved apps**, only where the admin allows listing them (`mdm.agent_ui@1`
//!   `store_show_unapproved`): packages the server knows from its cached feed catalogues
//!   (Chocolatey, winget, apt, rpm, F-Droid) for the device's platform that the device's store
//!   doesn't offer. They are searched on the server (`GET /device/v1/store/catalog`), never
//!   installed from the device, and can only be *requested* (`POST /device/v1/store/requests`).
//!   An admin approves a request in the console, which tracks the package so it goes through the
//!   usual quarantine, version approval and offer steps.
//!
//! Versioning: both device API paths are new in `/device/v1` (additive). Older agents never call
//! them; a newer agent against an older server gets `404` and shows no unapproved apps. Every field
//! added later must be optional on both sides (AGENTS.md rule 5).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Most items one page carries (store and catalogue).
pub const MAX_PAGE: u32 = 200;
/// Default page size.
pub const DEFAULT_PAGE: u32 = 50;
/// Longest search text.
pub const MAX_QUERY: usize = 100;
/// Longest reason a user gives with a request.
pub const MAX_REASON: usize = 500;

/// Which apps of the store a page shows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoreFilter {
    /// Every app the store offers, installed or not.
    #[default]
    All,
    /// Installed (also those with an update).
    Installed,
    /// Not installed yet.
    Available,
    /// Installed, and the policy offers another version.
    Updates,
    #[serde(other)]
    Unknown,
}

/// How many apps each filter holds (with the search and category applied), for the filter tabs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreCounts {
    pub all: u32,
    pub installed: u32,
    pub available: u32,
    pub updates: u32,
}

/// One category and how many apps it holds (search applied, state filter not).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CategoryCount {
    pub name: String,
    pub count: u32,
}

/// One page of the store (`store_list`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StorePage {
    /// Apps matching search, category and filter.
    pub total: u32,
    pub offset: u32,
    pub apps: Vec<crate::local::StoreApp>,
    #[serde(default)]
    pub counts: StoreCounts,
    /// Categories of the apps matching the search, by name.
    #[serde(default)]
    pub categories: Vec<CategoryCount>,
    /// The admin lets this device list unapproved apps (the store then offers a toggle).
    #[serde(default)]
    pub unapproved_allowed: bool,
    /// The category icon set for this device (`mdm_core::store_icons::resolve`; added 5 Dec
    /// 2026, absent from older agents): stores draw apps without an icon from it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon_set: Option<String>,
}

/// A request's state, as the device sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestState {
    /// Waiting for an admin.
    Pending,
    /// Approved: the app is being prepared and appears in the store once a version is approved
    /// and offered.
    Approved,
    Denied,
    #[serde(other)]
    Unknown,
}

/// The latest request for one package from this device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestStatus {
    pub id: Uuid,
    pub state: RequestState,
    pub requested_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_at: Option<DateTime<Utc>>,
    /// The admin's note.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// A package from a feed catalogue that the device's store doesn't offer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogApp {
    pub feed_id: Uuid,
    /// The feed's id of the package (`7zip`, `Mozilla.Firefox`, `htop`, `org.fdroid.fdroid`).
    pub package_id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// The feed's name, e.g. "Chocolatey".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// The catalogue app it is tracked as, when it is (then the device may already offer it:
    /// the agent leaves those out by `mdm.app_id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_id: Option<Uuid>,
    /// This device's latest request for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<RequestStatus>,
}

/// `GET /device/v1/store/catalog?q=&offset=&limit=` and `agent_local@1` `store_catalog`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CatalogPage {
    pub total: u32,
    pub offset: u32,
    pub items: Vec<CatalogApp>,
}

/// `POST /device/v1/store/requests`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoreRequest {
    pub feed_id: Uuid,
    pub package_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The account that asked, as the agent read it from the local connection (never from the
    /// user's app).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
}

/// A package a request names, from the user's app over the local socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageRef {
    pub feed_id: Uuid,
    pub package_id: String,
}

/// Plain search text: trimmed, cut to `MAX_QUERY` characters, no control characters.
pub fn clean_query(q: &str) -> String {
    q.chars()
        .filter(|c| !c.is_control())
        .take(MAX_QUERY)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Page size within limits.
pub fn page_size(limit: Option<u32>) -> u32 {
    limit.unwrap_or(DEFAULT_PAGE).clamp(1, MAX_PAGE)
}

/// Whether an app matches a search: every word of `query` appears (case-insensitive) in one of
/// `fields`. An empty query matches everything.
pub fn matches(query: &str, fields: &[&str]) -> bool {
    let hay: Vec<String> = fields.iter().map(|f| f.to_lowercase()).collect();
    query
        .split_whitespace()
        .map(str::to_lowercase)
        .all(|w| hay.iter().any(|h| h.contains(&w)))
}

/// A category name as shown: trimmed, at most 60 characters; empty means none.
pub fn clean_category(c: &str) -> Option<String> {
    let c: String = c
        .chars()
        .filter(|c| !c.is_control())
        .take(60)
        .collect::<String>()
        .trim()
        .to_string();
    (!c.is_empty()).then_some(c)
}

/// Whether an app counts as installed for the filters.
fn installed(a: &crate::local::StoreApp) -> bool {
    use crate::local::StoreState::*;
    matches!(a.state, Installed | UpdateAvailable) || a.installed_version.is_some()
}

fn passes(a: &crate::local::StoreApp, f: StoreFilter) -> bool {
    use crate::local::StoreState;
    match f {
        StoreFilter::All | StoreFilter::Unknown => true,
        StoreFilter::Installed => installed(a),
        StoreFilter::Available => !installed(a),
        StoreFilter::Updates => a.state == StoreState::UpdateAvailable,
    }
}

/// One page of the store from every app it offers: those matching `query` (name, publisher,
/// description, category), `category` and `filter`, sorted by name, from `offset`. Counts per
/// filter and categories ignore the filter (and categories also the category) so the tabs can
/// show them. The same logic is mirrored by the Android agent (`android/core` `StorePage`).
pub fn page(
    apps: Vec<crate::local::StoreApp>,
    query: &str,
    category: Option<&str>,
    filter: StoreFilter,
    offset: u32,
    limit: u32,
) -> StorePage {
    let q = clean_query(query);
    let mut hits: Vec<crate::local::StoreApp> = apps
        .into_iter()
        .filter(|a| {
            matches(
                &q,
                &[
                    &a.name,
                    a.publisher.as_deref().unwrap_or_default(),
                    a.description.as_deref().unwrap_or_default(),
                    a.category.as_deref().unwrap_or_default(),
                ],
            )
        })
        .collect();
    let mut cats: std::collections::BTreeMap<String, (String, u32)> = Default::default();
    for a in &hits {
        if let Some(c) = &a.category {
            cats.entry(c.to_lowercase()).or_insert((c.clone(), 0)).1 += 1;
        }
    }
    let category = category.and_then(clean_category);
    if let Some(c) = &category {
        let c = c.to_lowercase();
        hits.retain(|a| a.category.as_deref().map(str::to_lowercase).as_deref() == Some(&c));
    }
    let counts = StoreCounts {
        all: hits.len() as u32,
        installed: hits.iter().filter(|a| installed(a)).count() as u32,
        available: hits.iter().filter(|a| !installed(a)).count() as u32,
        updates: hits
            .iter()
            .filter(|a| passes(a, StoreFilter::Updates))
            .count() as u32,
    };
    hits.retain(|a| passes(a, filter));
    hits.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then_with(|| a.id.cmp(&b.id))
    });
    let total = hits.len() as u32;
    let apps = hits
        .into_iter()
        .skip(offset as usize)
        .take(page_size(Some(limit)) as usize)
        .collect();
    StorePage {
        total,
        offset,
        apps,
        counts,
        categories: cats
            .into_values()
            .map(|(name, count)| CategoryCount { name, count })
            .collect(),
        unapproved_allowed: false,
        icon_set: None,
    }
}

/// The package format a Linux distribution installs natively, from its os-release `ID` (the
/// agents' inventory `os.distribution`): `deb`, `rpm` or `apk`; `None` when unknown. An Ubuntu
/// PC with the `rpm` tool installed still takes `.deb` packages, so this goes by distribution,
/// not by which tools are present. Used to offer Linux devices only the feeds and packages they
/// can install (the store's unapproved apps on the server, offered apps on the agent).
pub fn linux_package_format(distribution: &str) -> Option<&'static str> {
    let id = distribution.trim().trim_matches('"').to_ascii_lowercase();
    let deb = [
        "debian",
        "ubuntu",
        "linuxmint",
        "pop",
        "elementary",
        "kali",
        "raspbian",
        "zorin",
        "neon",
        "devuan",
        "mx",
        "deepin",
        "pureos",
        "parrot",
        "tails",
        "kubuntu",
        "xubuntu",
        "lubuntu",
        "ubuntu-core",
    ];
    let rpm = [
        "rhel",
        "rocky",
        "almalinux",
        "centos",
        "fedora",
        "ol",
        "amzn",
        "opensuse",
        "opensuse-leap",
        "opensuse-tumbleweed",
        "opensuse-microos",
        "sles",
        "sled",
        "suse",
        "nobara",
        "bazzite",
        "aurora",
        "bluefin",
        "eurolinux",
        "scientific",
        "mageia",
        "openmandriva",
        "centos-stream",
        "circle",
        "navy",
        "cloudlinux",
    ];
    if deb.contains(&id.as_str()) {
        Some("deb")
    } else if rpm.contains(&id.as_str()) {
        Some("rpm")
    } else if id == "alpine" || id == "postmarketos" {
        Some("apk")
    } else {
        None
    }
}

/// Whether a Linux package of `format` installs on a device of that native format. Formats
/// that aren't Linux packages (MSI, EXE, …) and devices of unknown format always fit.
pub fn linux_format_fits(package_format: &str, native: Option<&str>) -> bool {
    match (package_format, native) {
        ("deb" | "rpm" | "apk", Some(n)) => package_format == n,
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_package_formats_by_distribution() {
        assert_eq!(linux_package_format("ubuntu"), Some("deb"));
        assert_eq!(linux_package_format("\"Debian\""), Some("deb"));
        assert_eq!(linux_package_format("rocky"), Some("rpm"));
        assert_eq!(linux_package_format("fedora"), Some("rpm"));
        assert_eq!(linux_package_format("alpine"), Some("apk"));
        assert_eq!(linux_package_format("gentoo"), None);
        assert!(!linux_format_fits("rpm", Some("deb")));
        assert!(linux_format_fits("deb", Some("deb")));
        assert!(linux_format_fits("rpm", None));
        assert!(linux_format_fits("msi", Some("deb")));
    }
    use crate::local::{StoreApp, StoreState};

    fn app(name: &str, cat: Option<&str>, state: StoreState) -> StoreApp {
        StoreApp {
            id: name.to_lowercase(),
            name: name.into(),
            category: cat.map(String::from),
            installed_version: matches!(state, StoreState::Installed | StoreState::UpdateAvailable)
                .then(|| "1".to_string()),
            state,
            ..Default::default()
        }
    }

    #[test]
    fn pages_filters_and_categories() {
        let mut apps = vec![
            app("VLC", Some("Media"), StoreState::Installed),
            app("7-Zip", Some("Utilities"), StoreState::Available),
            app("NanaZip", Some("utilities"), StoreState::UpdateAvailable),
            app("Firefox", None, StoreState::Available),
        ];
        // Thousands still page quickly, in name order.
        for i in 0..3000 {
            apps.push(app(
                &format!("Tool {i:04}"),
                Some("Tools"),
                StoreState::Available,
            ));
        }
        let p = page(apps.clone(), "", None, StoreFilter::All, 0, 50);
        assert_eq!(p.total, 3004);
        assert_eq!(p.apps.len(), 50);
        assert_eq!(p.apps[0].name, "7-Zip");
        assert_eq!(p.counts.installed, 2);
        assert_eq!(p.counts.updates, 1);
        assert_eq!(
            p.categories
                .iter()
                .map(|c| (c.name.as_str(), c.count))
                .collect::<Vec<_>>(),
            [("Media", 1), ("Tools", 3000), ("Utilities", 2)]
        );
        let p = page(apps.clone(), "zip", None, StoreFilter::All, 0, 50);
        assert_eq!(p.total, 2);
        let p = page(
            apps.clone(),
            "zip",
            Some("UTILITIES"),
            StoreFilter::Updates,
            0,
            50,
        );
        assert_eq!(
            p.apps.iter().map(|a| a.name.as_str()).collect::<Vec<_>>(),
            ["NanaZip"]
        );
        assert_eq!(p.counts.all, 2);
        let p = page(apps.clone(), "", None, StoreFilter::Available, 2990, 50);
        assert_eq!(p.total, 3002);
        assert_eq!(p.apps.len(), 12);
        let p = page(apps, "", None, StoreFilter::Installed, 0, 50);
        assert_eq!(
            p.apps.iter().map(|a| a.name.as_str()).collect::<Vec<_>>(),
            ["NanaZip", "VLC"]
        );
    }

    #[test]
    fn search_matches_every_word_anywhere() {
        assert!(matches("", &["7-Zip"]));
        assert!(matches("zip", &["7-Zip", "Igor Pavlov"]));
        assert!(matches("ZIP pavlov", &["7-Zip", "Igor Pavlov"]));
        assert!(!matches("zip rar", &["7-Zip", "Igor Pavlov"]));
        assert_eq!(clean_query("  fire\u{0}fox  "), "firefox");
        assert_eq!(page_size(None), DEFAULT_PAGE);
        assert_eq!(page_size(Some(0)), 1);
        assert_eq!(page_size(Some(10_000)), MAX_PAGE);
        assert_eq!(clean_category("  "), None);
        assert_eq!(clean_category(" Office ").as_deref(), Some("Office"));
    }

    #[test]
    fn unknown_values_are_kept_apart() {
        let f: StoreFilter = serde_json::from_str("\"favourites\"").unwrap();
        assert_eq!(f, StoreFilter::Unknown);
        let s: RequestState = serde_json::from_str("\"cancelled\"").unwrap();
        assert_eq!(s, RequestState::Unknown);
        // Older servers' answers without the optional fields still read.
        let c: CatalogApp = serde_json::from_str(
            r#"{"feed_id":"00000000-0000-0000-0000-000000000001","package_id":"htop","name":"htop","later":1}"#,
        )
        .unwrap();
        assert!(c.request.is_none());
    }
}
