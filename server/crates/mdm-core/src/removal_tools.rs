// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Removal tools of antivirus makers, for products that can't be removed silently
//! (docs/design/remove-installed-apps.md, part 3). A policy names a tool of this list, never an
//! address or a file. The tool is opened by the person at the PC through Windows' administrator
//! prompt; MyDM never starts one by itself and passes no options.

use serde::{Deserialize, Serialize};

#[derive(Debug, PartialEq, Eq)]
pub struct Tool {
    pub id: &'static str,
    /// The maker, as people know it.
    pub maker: &'static str,
    /// Installed names it is for, as `windows.remove_apps@1` writes them.
    pub programs: &'static [&'static str],
    /// The maker's own download address.
    pub url: &'static str,
    pub file: &'static str,
    /// The organization in its signature; anything else is never opened.
    pub signer: &'static str,
}

pub const TOOLS: &[Tool] = &[Tool {
    id: "mcafee",
    maker: "McAfee",
    programs: &["McAfee*", "WebAdvisor by McAfee*"],
    url: "https://download.mcafee.com/molbin/iss-loc/SupportTools/MCPR/MCPR.exe",
    file: "MCPR.exe",
    signer: "McAfee, LLC",
}];

/// The largest tool taken: the known ones are 12 to 24 MB.
pub const MAX_BYTES: u64 = 100 << 20;

pub fn tool(id: &str) -> Option<&'static Tool> {
    TOOLS.iter().find(|t| t.id == id)
}

/// The tool for an installed program.
pub fn for_program(name: &str) -> Option<&'static Tool> {
    TOOLS
        .iter()
        .find(|t| t.programs.iter().any(|p| crate::uninstall::like(name, p)))
}

/// A program somebody at the PC has to remove, with its maker's tool or its own uninstaller
/// (`local::Status`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Waiting {
    /// The installed name.
    pub program: String,
    /// Whose tool it is; empty for the program's own uninstaller.
    #[serde(default)]
    pub maker: String,
    /// What to open, a file only administrators can change.
    pub path: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tools_are_found_by_program() {
        assert_eq!(for_program("McAfee LiveSafe").unwrap().id, "mcafee");
        assert_eq!(for_program("WebAdvisor by McAfee").unwrap().id, "mcafee");
        assert!(for_program("Norton 360").is_none());
        assert!(tool("mcafee").is_some() && tool("other").is_none());
        for t in TOOLS {
            assert!(t.url.starts_with("https://") && t.file.ends_with(".exe"));
        }
    }
}
