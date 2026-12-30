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
    let mut info = build(status.as_ref(), sync.as_ref(), chrono::Utc::now());
    info.views = Some(mdm_ui_core::view::menu(
        mdm_ui_core::view::Place::Apps,
        mdm_ui_core::view::AppView::Details,
    ));
    info
}

/// The tab to open for a requested id: that tab when the window has it, else the first.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn tab_index(info: &Info, id: &str) -> usize {
    info.tabs.iter().position(|t| t.id == id).unwrap_or(0)
}

/// **Sync now** of the Status tab and **Refresh** of the store: a check whose window follows it
/// with `mdm_ui_core::refresh::current`.
pub fn check() -> mdm_ui_core::refresh::Look {
    // Settings sync may just have been opened: start its watcher without waiting.
    std::thread::spawn(crate::sync_runner::check);
    mdm_ui_core::refresh::start()
}

/// A switch of the settings sync tab (`choose:<part>:on|off[:here]`): runs
/// `mydm-sync choose <part> on|off [--here]` as the person, which checks the part against the
/// policy, saves the choice and runs a round. `false` when the action isn't one or it failed.
pub fn choose(action: &str) -> bool {
    let Some((part, on, here)) = mdm_ui_core::info::parse_choose(action) else {
        return false;
    };
    if !mdm_user_sync::choices::known(&part) {
        return false;
    }
    let Some(p) = crate::sync_runner::program() else {
        return false;
    };
    let mut cmd = std::process::Command::new(p);
    cmd.args(["choose", &part, if on { "on" } else { "off" }]);
    if here {
        cmd.arg("--here");
    }
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.status().is_ok_and(|s| s.success())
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
