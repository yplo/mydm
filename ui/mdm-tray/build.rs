// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Windows: embed the MyDM icon, the manifest (common controls 6 for the task dialog, per-monitor
//! DPI, runs as the invoking user, supported OS from Windows 7 on) and version information
//! through `ui/assets/windows_resources.rs`, with MSVC and MinGW alike. Other targets: nothing.

include!("../assets/windows_resources.rs");

fn main() {
    if let Some(res) = embed_windows_resources(&WinResources {
        bin: "mdm-tray",
        manifest: "mdm-tray.manifest",
        assets: "../assets",
        product: "MyDM",
        description: "MyDM tray",
        original: "mydm-tray.exe",
    }) {
        compile_windows_resources(res, "mdm-tray");
    }
}
