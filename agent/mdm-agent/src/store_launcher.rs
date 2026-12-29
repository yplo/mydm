// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! "MyDM App Store" in the Start menu and the Linux app menu (docs/WINDOWS-LINUX.md "App store").
//!
//! The packages install the entry for every user. Each round makes it follow `mdm.agent_ui@1`
//! `show_app_store`: an entry that opens a store the admin turned off is taken out of the menu, and
//! comes back when the store is on again (Windows: also when the shortcut went missing).
//!
//! - Windows: the MSI's shortcut for all users is removed or written again.
//! - Linux: the package's file is never changed. A whole entry of the same name with `NoDisplay=true`
//!   under `/usr/local/share/applications`, which desktops read before `/usr/share`, takes it out.
//!   Not `Hidden=true`: KDE Plasma 5 drops such a file and shows the package's entry again.
//!
//! FreeBSD has no tray and no store app, so there is no entry.

use crate::sys::{Shortcut, Sys};
use mdm_core::Platform;
use std::io;
use std::path::Path;

const WIN_SHORTCUT: &str =
    r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\MyDM App Store.lnk";
const LINUX_ENTRY: &str = "/usr/share/applications/mydm-store.desktop";
pub const LINUX_HIDE: &str = "/usr/local/share/applications/mydm-store.desktop";
/// First line of our file: one without it was put there by somebody else and stays.
const MARK: &str = "# Written by mydm-agent: the app store is turned off by policy.";

/// Makes the entry match the policy. Returns what couldn't be done.
pub fn apply(sys: &dyn Sys, show: bool) -> Option<String> {
    let r = match sys.platform() {
        Platform::Windows => windows(sys, show),
        Platform::Linux => linux(sys, show),
        _ => Ok(()),
    };
    r.err().map(|e| format!("app store menu entry: {e}"))
}

fn windows(sys: &dyn Sys, show: bool) -> io::Result<()> {
    let link = Path::new(WIN_SHORTCUT);
    let there = sys.path_exists(link);
    if !show {
        return if there { sys.remove(link) } else { Ok(()) };
    }
    let tray = crate::names::beside_agent(crate::names::TRAY_EXE);
    if there || !sys.path_exists(Path::new(&tray)) {
        return Ok(());
    }
    // As the MSI makes it (agent/packaging/mdm-agent.wxs, StoreStartMenu), at the same path, so
    // uninstalling removes this one too.
    sys.write_shortcut(&Shortcut {
        path: link.into(),
        icon: tray.clone().into(),
        target: tray,
        arguments: "--store".into(),
        app_user_model_id: "MyDM.AppStore".into(),
        description: "Install the apps your organization offers".into(),
        ..Default::default()
    })
}

fn linux(sys: &dyn Sys, show: bool) -> io::Result<()> {
    let hide = Path::new(LINUX_HIDE);
    let ours = match sys.read(hide)? {
        Some(b) if !b.starts_with(MARK.as_bytes()) => return Ok(()),
        Some(_) => true,
        None => false,
    };
    if show {
        return if ours { sys.remove(hide) } else { Ok(()) };
    }
    if ours || !sys.path_exists(Path::new(LINUX_ENTRY)) {
        return Ok(());
    }
    let text = format!(
        "{MARK}\n[Desktop Entry]\nType=Application\nName=MyDM App Store\n\
         Exec=/usr/bin/mydm-tray --store\nIcon=mydm\nNoDisplay=true\n"
    );
    sys.write(hide, text.as_bytes(), 0o644)
}

/// The agent goes: nothing of ours stays behind in `/usr/local`.
pub fn forget(sys: &dyn Sys) -> Option<String> {
    match sys.platform() {
        Platform::Linux => apply(sys, true),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;

    #[test]
    fn windows_entry_follows_the_policy() {
        let sys = FakeSys::new(Platform::Windows);
        // No tray installed: nothing the entry could open.
        assert_eq!(apply(&sys, true), None);
        assert!(sys.file(WIN_SHORTCUT).is_none());

        sys.put(&crate::names::beside_agent(crate::names::TRAY_EXE), "exe");
        assert_eq!(apply(&sys, true), None);
        let made = sys.file(WIN_SHORTCUT).expect("made again when missing");
        assert!(made.contains("--store"), "{made}");

        // The MSI's own shortcut is left as it is.
        sys.put(WIN_SHORTCUT, "msi");
        assert_eq!(apply(&sys, true), None);
        assert_eq!(sys.file(WIN_SHORTCUT).as_deref(), Some("msi"));

        assert_eq!(apply(&sys, false), None);
        assert!(sys.file(WIN_SHORTCUT).is_none());
    }

    #[test]
    fn linux_entry_follows_the_policy() {
        let sys = FakeSys::new(Platform::Linux);
        // Headless: no entry to hide.
        assert_eq!(apply(&sys, false), None);
        assert!(sys.file(LINUX_HIDE).is_none());

        sys.put(LINUX_ENTRY, "[Desktop Entry]");
        assert_eq!(apply(&sys, false), None);
        let hide = sys.file(LINUX_HIDE).unwrap();
        // Without Exec, KDE takes the file for broken and shows the package's entry.
        assert!(
            hide.contains("\nExec=") && hide.contains("\nNoDisplay=true\n"),
            "{hide}"
        );
        assert_eq!(sys.file(LINUX_ENTRY).as_deref(), Some("[Desktop Entry]"));
        assert_eq!(forget(&sys), None);
        assert!(sys.file(LINUX_HIDE).is_none());

        // An administrator's own file of that name is never touched.
        sys.put(LINUX_HIDE, "[Desktop Entry]\nName=Ours");
        assert_eq!(apply(&sys, false), None);
        assert_eq!(apply(&sys, true), None);
        assert_eq!(
            sys.file(LINUX_HIDE).as_deref(),
            Some("[Desktop Entry]\nName=Ours")
        );
    }
}
