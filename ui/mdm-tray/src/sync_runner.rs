// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Keeps `mydm-sync watch` running while settings sync is on and open on this device
//! (docs/design/user-settings-sync.md, "Where the code runs"). The tray checks every five
//! minutes (and right after **Sync now**); nothing starts for people who never turn sync on, and
//! a watcher that stopped (sync locked, the agent restarted) is started again at the next check.
//! The watcher runs as the person, like the tray, without a window.

use mdm_ui_core::info::SyncState;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::Duration;

static CHILD: Mutex<Option<Child>> = Mutex::new(None);

/// `mydm-sync` next to the tray (cargo's `mdm-sync` in a development build).
pub(crate) fn program() -> Option<PathBuf> {
    let dir = std::env::current_exe().ok()?.parent()?.to_path_buf();
    let ext = std::env::consts::EXE_SUFFIX;
    ["mydm-sync", "mdm-sync"]
        .iter()
        .map(|n| dir.join(format!("{n}{ext}")))
        .find(|p| p.is_file())
}

/// Starts the watcher when sync is on and none runs; stops it when sync is no longer on.
pub fn check() {
    let on = mdm_user_sync::summary::collect().is_some_and(|s| s.state == SyncState::On);
    let Ok(mut child) = CHILD.lock() else {
        return;
    };
    if let Some(c) = child.as_mut() {
        match c.try_wait() {
            Ok(None) if on => return,
            Ok(None) => {
                let _ = c.kill();
                let _ = c.wait();
            }
            _ => {}
        }
        *child = None;
    }
    if !on {
        return;
    }
    let Some(p) = program() else {
        return;
    };
    let mut cmd = Command::new(p);
    cmd.arg("watch")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    *child = cmd.spawn().ok();
}

/// The background check, started once by the tray.
pub fn start() {
    std::thread::spawn(|| loop {
        check();
        std::thread::sleep(Duration::from_secs(300));
    });
}

/// Stops the watcher when the tray exits.
pub fn stop() {
    if let Ok(mut child) = CHILD.lock() {
        if let Some(mut c) = child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}
