// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Shared by the build scripts of MyDM's Windows programs (mydm-agent, mydm-tray, mydmctl,
// mdm-keytool) through `include!`: embeds the MyDM icon (flat for Windows 10 and 11, glossy
// `mydm.ico` in the Windows 7 to 8.1 build; both drawn by ui/assets/make-icon.py), the application manifest and version information into one binary, with MSVC
// (rc.exe) and MinGW cross-builds (windres) alike. Other targets: nothing.

include!("version.rs");

/// What one binary gets: its manifest file (relative to the crate) and the version strings.
#[allow(dead_code)]
struct WinResources<'a> {
    bin: &'a str,
    manifest: &'a str,
    assets: &'a str,
    product: &'a str,
    description: &'a str,
    original: &'a str,
}

#[allow(dead_code)]
fn embed_windows_resources(r: &WinResources) -> Option<winresource::WindowsResource> {
    // On every system: the crate reads it as `env!("MYDM_VERSION")`.
    let version = mydm_version();
    println!("cargo:rerun-if-changed={}/version.rs", r.assets);
    println!("cargo:rerun-if-changed={}/windows_resources.rs", r.assets);
    println!("cargo:rerun-if-changed=build.rs");
    let older = std::env::var("CARGO_CFG_TARGET_VENDOR").as_deref() == Ok("win7");
    let icon = format!(
        "{}/{}",
        r.assets,
        if older { "mydm.ico" } else { "mydm-dark.ico" }
    );
    println!("cargo:rerun-if-changed={}", r.manifest);
    println!("cargo:rerun-if-changed={icon}");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return None;
    }
    // FILEVERSION is four 16-bit numbers: major.minor.patch.0 (pre-release suffixes dropped).
    let nums: Vec<u64> = version
        .split(['-', '+'])
        .next()
        .unwrap_or_default()
        .split('.')
        .map(|p| p.parse().unwrap_or(0))
        .chain(std::iter::repeat(0))
        .take(4)
        .collect();
    let packed = (nums[0] << 48) | (nums[1] << 32) | (nums[2] << 16) | nums[3];
    let mut res = winresource::WindowsResource::new();
    res.set_manifest_file(r.manifest)
        .set_icon(&icon)
        .set("ProductName", r.product)
        .set("FileDescription", r.description)
        .set("CompanyName", "MyDM")
        .set("InternalName", r.original.trim_end_matches(".exe"))
        .set("OriginalFilename", r.original)
        .set(
            "LegalCopyright",
            "Copyright 2026 MyDM contributors, LGPL-3.0-only",
        )
        .set("ProductVersion", &version)
        .set("FileVersion", &version)
        .set_version_info(winresource::VersionInfo::FILEVERSION, packed)
        .set_version_info(winresource::VersionInfo::PRODUCTVERSION, packed);
    Some(res)
}

/// Compiles the resources into `r.bin` only (test executables get none).
#[allow(dead_code)]
fn compile_windows_resources(res: winresource::WindowsResource, bin: &str) {
    if let Err(e) = res.compile_for(bin) {
        panic!("embedding the Windows icon, manifest and version information failed: {e}");
    }
}
