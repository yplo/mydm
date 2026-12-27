// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Linux: the App Store and the MyDM window as an app of the desktop itself (`ui/mdm-linux`;
//! packages `mydm-agent-gnome`, `-kde`, `-xfce`). Where none is installed, or it doesn't start
//! (a library is missing), the caller shows the same content as a page (`open_page.rs`).

use anyhow::{Context, Result};
use std::path::PathBuf;
use std::process::Command;

/// The programs that fit `XDG_CURRENT_DESKTOP`, best first. Other desktops (Cinnamon, MATE) can
/// use the ones made with GTK, when an admin installed one.
fn fitting(desktop: &str) -> &'static [&'static str] {
    let d = desktop.to_ascii_uppercase();
    let is = |name: &str| d.split(':').any(|p| p == name);
    if is("KDE") {
        &["mydm-kde"]
    } else if is("XFCE") {
        &["mydm-xfce"]
    } else if is("GNOME") || is("UNITY") {
        &["mydm-gnome"]
    } else {
        &["mydm-xfce", "mydm-gnome"]
    }
}

/// Start the app with `args` (may wait a few seconds, as `open_page::open`).
pub fn open(args: &[&str]) -> Result<()> {
    let desktop = std::env::var("XDG_CURRENT_DESKTOP").unwrap_or_default();
    let beside = std::env::current_exe()
        .ok()
        .and_then(|e| Some(e.parent()?.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("/usr/bin"));
    let app = fitting(&desktop)
        .iter()
        .map(|n| beside.join(n))
        .find(|p| p.is_file())
        .context("no native app for this desktop")?;
    crate::open_page::start(Command::new(app).args(args), None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_desktop_gets_its_own_app() {
        assert_eq!(fitting("ubuntu:GNOME"), ["mydm-gnome"]);
        assert_eq!(fitting("KDE"), ["mydm-kde"]);
        assert_eq!(fitting("XFCE"), ["mydm-xfce"]);
        assert_eq!(fitting("X-Cinnamon"), ["mydm-xfce", "mydm-gnome"]);
        assert_eq!(fitting(""), ["mydm-xfce", "mydm-gnome"]);
    }
}
