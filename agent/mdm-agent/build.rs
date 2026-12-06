// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Windows targets: embed the MyDM icon, the application manifest (`mdm-agent.exe.manifest`:
//! asInvoker, supported OS from Windows 7 on, long paths, UTF-8) and version information (product,
//! company, file and product version from `MDM_AGENT_VERSION` or the crate version) into
//! mdm-agent.exe, through `ui/assets/windows_resources.rs`. Works with MSVC (rc.exe from the
//! Windows SDK) and with MinGW cross-builds (windres). Other targets: nothing.

include!("../../ui/assets/windows_resources.rs");

fn main() {
    let Some(res) = embed_windows_resources(&WinResources {
        bin: "mdm-agent",
        manifest: "mdm-agent.exe.manifest",
        assets: "../../ui/assets",
        product: "MyDM Agent",
        description: "MyDM device management agent",
        original: "mydm-agent.exe",
    }) else {
        return;
    };
    // Windows PE (network installs run `mdm-agent pe-install` there) has no pdh.dll, which the
    // inventory's CPU counters import: load it only when first used, so the exe starts in PE.
    // MSVC only; MinGW builds can't delay-load, so network installs need an MSVC-built agent.
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg-bin=mdm-agent=/DELAYLOAD:pdh.dll");
        println!("cargo:rustc-link-arg-bin=mdm-agent=delayimp.lib");
    }
    // Only the mdm-agent binary (the integration test executables get no resources).
    compile_windows_resources(res, "mdm-agent");
}
