// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Text of the full-screen app store (PLAN.md, "Optional settings view and app store (Windows and
//! Linux)"; `mdm_core::store`). The store is drawn by the WinUI 3 app on Windows (`ui/mdm-store`)
//! and by the web store the tray serves on Linux and older Windows (`ui/mdm-tray/src/store.html`);
//! both take their words from [`strings`], so there is one translation of each, in this crate's
//! catalogs. The store fills `{placeholders}` itself.

use crate::i18n::tr;
use mdm_core::store::{StorePage, NO_CATEGORY};
use serde_json::{Map, Value};

/// Every word the store shows: English → the current language.
pub fn strings() -> Map<String, Value> {
    let pairs = [
        ("App Store", tr("App Store")),
        ("Install all updates", tr("Install all updates")),
        ("Install all updates ({n})", tr("Install all updates ({n})")),
        ("Search apps", tr("Search apps")),
        ("All", tr("All")),
        ("Installed", tr("Installed")),
        ("Available", tr("Available")),
        ("Updates", tr("Updates")),
        ("History", tr("History")),
        (
            "What was installed, updated and removed on this device in the last year.",
            tr("What was installed, updated and removed on this device in the last year."),
        ),
        (
            "Nothing was installed, updated or removed yet.",
            tr("Nothing was installed, updated or removed yet."),
        ),
        ("Today", tr("Today")),
        ("Yesterday", tr("Yesterday")),
        ("Updated", tr("Updated")),
        ("Removed", tr("Removed")),
        (
            "Managed by your organization",
            tr("Managed by your organization"),
        ),
        ("Categories", tr("Categories")),
        ("All categories", tr("All categories")),
        ("Show unapproved apps", tr("Show unapproved apps")),
        ("Install", tr("Install")),
        ("Update", tr("Update")),
        ("Open", tr("Open")),
        ("Try again", tr("Try again")),
        ("Restart to finish", tr("Restart to finish")),
        ("Restart to continue", tr("Restart to continue")),
        ("Restart now", tr("Restart now")),
        ("Restart the computer now?", tr("Restart the computer now?")),
        (
            "Save your work first. The installation goes on after the restart.",
            tr("Save your work first. The installation goes on after the restart."),
        ),
        (
            "Somebody else is signed in too and would lose unsaved work. Restart anyway?",
            tr("Somebody else is signed in too and would lose unsaved work. Restart anyway?"),
        ),
        ("Restarting…", tr("Restarting…")),
        ("Update available", tr("Update available")),
        ("Not installed", tr("Not installed")),
        (
            "Installed by your organization",
            tr("Installed by your organization"),
        ),
        ("Waiting to be installed", tr("Waiting to be installed")),
        ("Failed: {reason}", tr("Failed: {reason}")),
        ("Waiting to try again", tr("Waiting to try again")),
        ("Version {version}", tr("Version {version}")),
        (
            "Installed {installed}, offered {version}",
            tr("Installed {installed}, offered {version}"),
        ),
        ("Driver update", tr("Driver update")),
        ("Firmware update", tr("Firmware update")),
        ("Windows update", tr("Windows update")),
        ("Windows updates", tr("Windows updates")),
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
        ("View", tr("View")),
        ("Large icons", tr("Large icons")),
        ("Tiles", tr("Tiles")),
        ("List", tr("List")),
        ("Details", tr("Details")),
        ("No category", tr("No category")),
        ("Description", tr("Description")),
        ("Publisher", tr("Publisher")),
        ("Category", tr("Category")),
        ("Version", tr("Version")),
        ("Source", tr("Source")),
        ("Website", tr("Website")),
        ("Back", tr("Back")),
        ("About MyDM", tr("About MyDM")),
        ("Close", tr("Close")),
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
    // Why an app didn't install: the agent names the sentence and the store fills it in.
    for k in mdm_core::store_failure::SENTENCES {
        m.insert(k.into(), Value::String(tr(k)));
    }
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
    // What an install does now (`crate::step`), by kind.
    for (k, v) in crate::step::strings() {
        m.insert(k, Value::String(v));
    }
    // The language the words are in, for the dates of the history.
    m.insert("about.lang".into(), Value::String(crate::i18n::language()));
    // The person's View choice, when they made one (`crate::view`).
    if let Some(v) = crate::view::saved(crate::view::Place::Store) {
        m.insert("view.store".into(), Value::String(v.id().into()));
    }
    m
}

/// The categories of a page to choose from: what `store_list` `category` takes, the name to show,
/// and how many apps. The apps without one come last.
pub fn categories(p: &StorePage) -> Vec<(String, String, u32)> {
    let none = p
        .uncategorized
        .map(|n| (NO_CATEGORY.to_string(), tr("No category"), n));
    p.categories
        .iter()
        .map(|c| (c.name.clone(), crate::text::category(&c.name), c.count))
        .chain(none)
        .collect()
}

/// The chosen category went with its last app: the store shows all apps then.
pub fn category_gone(p: &StorePage, category: Option<&str>) -> bool {
    category.is_some_and(|c| {
        !categories(p)
            .iter()
            .any(|(k, ..)| k.to_lowercase() == c.to_lowercase())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apps_without_a_category_come_last() {
        let _g = crate::text::tests::LANG_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::i18n::set_language("en");
        let mut p = StorePage {
            categories: vec![mdm_core::store::CategoryCount {
                name: "Tools".into(),
                count: 2,
            }],
            ..Default::default()
        };
        assert_eq!(categories(&p).len(), 1);
        assert!(category_gone(&p, Some(NO_CATEGORY)));
        p.uncategorized = Some(3);
        let none = (NO_CATEGORY.to_string(), "No category".to_string(), 3);
        assert_eq!(categories(&p)[1], none);
        assert!(!category_gone(&p, Some(NO_CATEGORY)));
        assert!(!category_gone(&p, Some("tools")));
        assert!(category_gone(&p, Some("Games")));
        assert!(!category_gone(&p, None));
    }

    #[test]
    fn every_key_is_its_english_text() {
        let _g = crate::text::tests::LANG_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::i18n::set_language("en");
        for (k, v) in super::strings() {
            if ["about.", "view.", "step."]
                .iter()
                .any(|p| k.starts_with(p))
            {
                continue;
            }
            assert_eq!(v.as_str(), Some(k.as_str()));
        }
        crate::i18n::set_language("de");
        assert_eq!(super::strings()["Install"], "Installieren");
        crate::i18n::set_language("en");
    }
}
