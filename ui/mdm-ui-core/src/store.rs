// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Text of the full-screen app store (PLAN.md, "Optional settings view and app store (Windows and
//! Linux)"; `mdm_core::store`). The store is drawn by the WinUI 3 app on Windows (`ui/mdm-store`)
//! and by the web store the tray serves on Linux and older Windows (`ui/mdm-tray/src/store.html`);
//! both take their words from [`strings`], so there is one translation of each, in this crate's
//! catalogs. The store fills `{placeholders}` itself.

use crate::i18n::tr;
use serde_json::{Map, Value};

/// Every word the store shows: English → the current language.
pub fn strings() -> Map<String, Value> {
    let pairs = [
        ("App Store", tr("App Store")),
        ("Search apps", tr("Search apps")),
        ("All", tr("All")),
        ("Installed", tr("Installed")),
        ("Available", tr("Available")),
        ("Updates", tr("Updates")),
        ("Categories", tr("Categories")),
        ("All categories", tr("All categories")),
        ("Show unapproved apps", tr("Show unapproved apps")),
        ("Install", tr("Install")),
        ("Update", tr("Update")),
        ("Open", tr("Open")),
        ("Installing…", tr("Installing…")),
        ("Try again", tr("Try again")),
        ("Update available", tr("Update available")),
        ("Not installed", tr("Not installed")),
        (
            "Installed by your organization",
            tr("Installed by your organization"),
        ),
        ("Waiting to be installed", tr("Waiting to be installed")),
        ("Failed: {reason}", tr("Failed: {reason}")),
        ("Version {version}", tr("Version {version}")),
        (
            "Installed {installed}, offered {version}",
            tr("Installed {installed}, offered {version}"),
        ),
        ("Driver update", tr("Driver update")),
        ("Firmware update", tr("Firmware update")),
        ("No apps match.", tr("No apps match.")),
        (
            "Your organization hasn't offered any apps yet.",
            tr("Your organization hasn't offered any apps yet."),
        ),
        ("{from}–{to} of {total}", tr("{from}–{to} of {total}")),
        ("Previous", tr("Previous")),
        ("Next", tr("Next")),
        ("Unapproved apps", tr("Unapproved apps")),
        (
            "These apps aren't approved for this device. You can ask IT for one.",
            tr("These apps aren't approved for this device. You can ask IT for one."),
        ),
        ("From {source}", tr("From {source}")),
        ("Request", tr("Request")),
        ("Requested", tr("Requested")),
        ("Approved, being prepared", tr("Approved, being prepared")),
        ("Denied", tr("Denied")),
        ("Note from IT: {note}", tr("Note from IT: {note}")),
        ("Request {name}", tr("Request {name}")),
        (
            "Why do you need it? (optional)",
            tr("Why do you need it? (optional)"),
        ),
        ("Send request", tr("Send request")),
        ("Cancel", tr("Cancel")),
        (
            "Request sent. IT will look at it.",
            tr("Request sent. IT will look at it."),
        ),
        ("Couldn't send: {reason}", tr("Couldn't send: {reason}")),
        (
            "Unapproved apps can't be listed right now: {reason}",
            tr("Unapproved apps can't be listed right now: {reason}"),
        ),
        (
            "The store can't reach the MyDM agent.",
            tr("The store can't reach the MyDM agent."),
        ),
        (
            "The app store is turned off on this device.",
            tr("The app store is turned off on this device."),
        ),
        ("Refresh", tr("Refresh")),
        ("About MyDM", tr("About MyDM")),
        (
            "Source code and license on GitHub",
            tr("Source code and license on GitHub"),
        ),
        ("License: {license}", tr("License: {license}")),
    ];
    let mut m: Map<String, Value> = pairs
        .into_iter()
        .map(|(k, v)| (k.to_string(), Value::String(v)))
        .collect();
    // Not words but the About footer's facts (`crate::about`); keys start with `about.` so the
    // English-key test skips them.
    for (k, v) in [
        ("about.version", crate::about::VERSION),
        ("about.copyright", crate::about::COPYRIGHT),
        ("about.license", crate::about::LICENCE),
        ("about.url", crate::about::PROJECT_URL),
    ] {
        m.insert(k.into(), Value::String(v.into()));
    }
    m
}

#[cfg(test)]
mod tests {
    #[test]
    fn every_key_is_its_english_text() {
        let _g = crate::text::tests::LANG_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::i18n::set_language("en");
        for (k, v) in super::strings() {
            if k.starts_with("about.") {
                continue;
            }
            assert_eq!(v.as_str(), Some(k.as_str()));
        }
        crate::i18n::set_language("de");
        assert_eq!(super::strings()["Install"], "Installieren");
        crate::i18n::set_language("en");
    }
}
