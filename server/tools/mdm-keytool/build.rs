// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Windows: embed the MyDM icon, the command-line manifest (`ui/assets/cli.manifest`) and version
//! information into mdm-keytool.exe through `ui/assets/windows_resources.rs`. Other targets: nothing.

include!("../../../ui/assets/windows_resources.rs");

fn main() {
    if let Some(res) = embed_windows_resources(&WinResources {
        bin: "mdm-keytool",
        manifest: "../../../ui/assets/cli.manifest",
        assets: "../../../ui/assets",
        product: "MyDM",
        description: "MyDM offline key tool",
        original: "mdm-keytool.exe",
    }) {
        compile_windows_resources(res, "mdm-keytool");
    }
}
