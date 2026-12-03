// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Windows (MSVC): embed the manifest (common controls 6 for the task dialog, per-monitor DPI,
//! runs as the invoking user). Other targets fall back to a message box at run time.
fn main() {
    println!("cargo:rerun-if-changed=mdm-tray.manifest");
    let target = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target == "windows" && env == "msvc" {
        let m = std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap())
            .join("mdm-tray.manifest");
        println!("cargo:rustc-link-arg-bins=/MANIFEST:EMBED");
        println!("cargo:rustc-link-arg-bins=/MANIFESTINPUT:{}", m.display());
    }
}
