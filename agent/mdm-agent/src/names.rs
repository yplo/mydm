// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The names the agent's packages, files and service carry on a device (AGENTS.md "Names on
//! devices"): everything a person sees is `mydm-…`. The baseline release (4 Dec 2026) dropped the
//! handling of the `mdm-…` names used before 2 Dec 2026: installs that old are reinstalled.
//!
//! What stays `mdm`: the local sockets (`/run/mdm`), setting types and wire names.

use std::path::{Path, PathBuf};

pub const PACKAGE: &str = "mydm-agent";
pub const DESKTOP_PACKAGE: &str = "mydm-agent-desktop";
/// The package names to look for (one each since the baseline release).
pub const PACKAGES: [&str; 1] = [PACKAGE];
pub const DESKTOP_PACKAGES: [&str; 1] = [DESKTOP_PACKAGE];

/// The App Store and the MyDM window as an app of one desktop (`crate::desktop_app`); each depends
/// on the desktop add-on.
pub const DESKTOP_APPS: [&str; 3] = ["mydm-agent-gnome", "mydm-agent-kde", "mydm-agent-xfce"];

pub const UNIT: &str = "mydm-agent.service";

/// FreeBSD: the rc.d service (`service mydm_agent …`, `mydm_agent_enable` in rc.conf) and where
/// the package puts the agent (docs/design/freebsd-agent.md).
pub const RC_NAME: &str = "mydm_agent";
pub const RC_SCRIPT: &str = "/usr/local/etc/rc.d/mydm_agent";
pub const FREEBSD_BIN: &str = "/usr/local/sbin/mydm-agent";

pub const BIN: &str = "/usr/bin/mydm-agent";
pub const STATIC_BIN: &str = "/usr/local/bin/mydm-agent";
pub const TRAY_BINS: [&str; 1] = ["/usr/bin/mydm-tray"];

pub const WIN_DIR: &str = r"C:\Program Files\MyDM";
pub const AGENT_EXE: &str = "mydm-agent.exe";
pub const TRAY_EXE: &str = "mydm-tray.exe";
pub const CREDPROV_DLL: &str = "mydm-credprov.dll";

/// A file installed beside the running agent (the Windows install folder).
pub fn beside_agent(name: &str) -> String {
    let dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from(WIN_DIR));
    dir.join(name).to_string_lossy().into_owned()
}
