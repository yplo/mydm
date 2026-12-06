// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The information window's content (owner, 5 Dec 2026): the agent's status over the local
//! socket and the settings sync summary (`mdm_user_sync::summary`, names and counts only), turned
//! into tabs by `mdm_ui_core::info`. Shown by the native Windows window (`info_win.rs`), the Linux
//! page (`store.rs`, `/info`) and printed as JSON by `mydm-tray --info-json` (for the WinUI 3
//! window and lab checks).

use mdm_ui_core::info::{build, Info};

/// Tab ids, in the order the window shows them.
pub const TABS: [&str; 4] = ["status", "settings", "sync", "about"];

/// Read everything now (blocking: call it off the window's thread).
pub fn collect() -> Info {
    let status = mdm_ui_core::Client::connect()
        .and_then(|mut c| c.status())
        .ok();
    let sync = mdm_user_sync::summary::collect();
    build(status.as_ref(), sync.as_ref(), chrono::Utc::now())
}

/// The tab to open for a requested id: that tab when the window has it, else the first.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn tab_index(info: &Info, id: &str) -> usize {
    info.tabs.iter().position(|t| t.id == id).unwrap_or(0)
}

/// Ask the agent for a sync round (the Status tab's **Sync now**).
pub fn sync_now() {
    if let Ok(mut c) = mdm_ui_core::Client::connect() {
        let _ = c.sync_now();
    }
    // Settings sync may just have been opened: start its watcher without waiting.
    std::thread::spawn(crate::sync_runner::check);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_tabs_open_the_first() {
        let info = build(None, None, chrono::Utc::now());
        assert_eq!(tab_index(&info, "about"), 1);
        assert_eq!(tab_index(&info, "nope"), 0);
        assert!(info.tabs.iter().all(|t| TABS.contains(&t.id.as_str())));
    }
}
