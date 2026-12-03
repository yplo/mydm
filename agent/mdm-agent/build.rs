// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Windows targets: embed the application manifest (`mdm-agent.exe.manifest`: asInvoker,
//! supported OS, long paths, UTF-8) and version information (product, company, file and product
//! version from `MDM_AGENT_VERSION` or the crate version) into mdm-agent.exe. Works with MSVC
//! (rc.exe from the Windows SDK) and with MinGW cross-builds (windres). Other targets: nothing.

fn main() {
    println!("cargo:rerun-if-changed=mdm-agent.exe.manifest");
    println!("cargo:rerun-if-env-changed=MDM_AGENT_VERSION");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let version = std::env::var("MDM_AGENT_VERSION")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| std::env::var("CARGO_PKG_VERSION").unwrap_or_default());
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
    res.set_manifest_file("mdm-agent.exe.manifest")
        .set("ProductName", "MyDM Agent")
        .set("FileDescription", "MyDM device management agent")
        .set("CompanyName", "MyDM")
        .set("InternalName", "mydm-agent")
        .set("OriginalFilename", "mydm-agent.exe")
        .set("LegalCopyright", "MyDM contributors")
        .set("ProductVersion", &version)
        .set("FileVersion", &version)
        .set_version_info(winresource::VersionInfo::FILEVERSION, packed)
        .set_version_info(winresource::VersionInfo::PRODUCTVERSION, packed);
    // Windows PE (network installs run `mdm-agent pe-install` there) has no pdh.dll, which the
    // inventory's CPU counters import: load it only when first used, so the exe starts in PE.
    // MSVC only; MinGW builds can't delay-load, so network installs need an MSVC-built agent.
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg-bin=mdm-agent=/DELAYLOAD:pdh.dll");
        println!("cargo:rustc-link-arg-bin=mdm-agent=delayimp.lib");
    }
    // Only the mdm-agent binary (the integration test executables get no resources).
    if let Err(e) = res.compile_for("mdm-agent") {
        panic!("embedding the Windows manifest and version information failed: {e}");
    }
}
