// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Windows: embed the MyDM icon, the command-line manifest and version information through
//! `ui/assets/windows_resources.rs`. Other targets: nothing.

include!("../assets/windows_resources.rs");

fn main() {
    if let Some(res) = embed_windows_resources(&WinResources {
        bin: "mdm-sync",
        manifest: "../assets/cli.manifest",
        assets: "../assets",
        product: "MyDM",
        description: "MyDM settings sync",
        original: "mydm-sync.exe",
    }) {
        compile_windows_resources(res, "mdm-sync");
    }
}
