// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Install progress of app store apps as notifications (PLAN.md, "Progress and notifications on
//! devices"): which apps are being installed and what changed since the last status, so each
//! desktop only shows, updates and removes its own kind of progress notification.

use mdm_core::local::{Status, StoreState};
use mdm_ui_core::step;
use std::collections::BTreeMap;

/// What one progress notification shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shown {
    /// "Downloading 7-Zip 24.08"
    pub title: String,
    /// "Downloading: 45.2 MB of 120.0 MB"
    pub line: String,
    /// The bar; `None` = indeterminate.
    pub percent: Option<u8>,
}

/// A size as every window of this app writes it.
pub fn size(bytes: u64) -> String {
    #[cfg(windows)]
    return crate::toast::size(bytes);
    #[cfg(not(windows))]
    mdm_ui_core::text::format_size(bytes)
}

#[derive(Default)]
pub struct Tracker(BTreeMap<String, Shown>);

impl Tracker {
    /// Changes since the last status: `(app id, Some(new look))` to show or update, `(id, None)`
    /// when that install ended (the "installed" or "didn't install" notice follows from poll.rs).
    pub fn changes(
        &mut self,
        s: Option<&Status>,
        size: &dyn Fn(u64) -> String,
    ) -> Vec<(String, Option<Shown>)> {
        let mut now = BTreeMap::new();
        for a in s
            .map(|s| s.apps.as_slice())
            .unwrap_or_default()
            .iter()
            .filter(|a| a.state == StoreState::Installing && a.restart.is_none())
        {
            let s = step::of(a, size);
            now.insert(
                a.id.clone(),
                Shown {
                    title: s.title,
                    line: s.line,
                    percent: s.percent,
                },
            );
        }
        let mut out = vec![];
        for id in self.0.keys() {
            if !now.contains_key(id) {
                out.push((id.clone(), None));
            }
        }
        for (id, shown) in &now {
            if self.0.get(id) != Some(shown) {
                out.push((id.clone(), Some(shown.clone())));
            }
        }
        self.0 = now;
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mdm_core::local::{InstallPhase, InstallProgress, StoreApp};
    use mdm_ui_core::text;

    #[test]
    fn show_update_end() {
        mdm_ui_core::i18n::set_language("en");
        let mut s = Status::default();
        s.apps.push(StoreApp {
            id: "7zip".into(),
            name: "7-Zip".into(),
            version: None,
            installed_version: None,
            state: StoreState::Installing,
            detail: None,
            progress: Some(InstallProgress {
                phase: InstallPhase::Downloading,
                done_bytes: 50,
                total_bytes: Some(100),
                ..Default::default()
            }),
            kind: None,
            ..Default::default()
        });
        let mut t = Tracker::default();
        let c = t.changes(Some(&s), &text::format_size);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].1.as_ref().unwrap().percent, Some(50));
        assert!(t.changes(Some(&s), &text::format_size).is_empty());
        s.apps[0].restart = Some(mdm_core::local::StoreRestart::Finish);
        assert_eq!(
            t.changes(Some(&s), &text::format_size),
            vec![("7zip".to_string(), None)],
            "no bar while it waits for a restart"
        );
        s.apps[0].restart = None;
        t.changes(Some(&s), &text::format_size);
        s.apps[0].state = StoreState::Installed;
        assert_eq!(
            t.changes(Some(&s), &text::format_size),
            vec![("7zip".to_string(), None)]
        );
    }
}
