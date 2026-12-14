// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Processor architectures in network boot (PLAN.md, "Network boot installs and recovery":
//! architectures). A boot image is for one architecture, read from the EFI boot files on its ISO
//! when it is added; a machine reports its own at the boot menu. An install starts only when the
//! two fit, and the console offers only profiles whose image fits the machine.
//!
//! Names are the agent package names: `x86_64`, `aarch64`, `i686`.
//!
//! What a machine reports: iPXE's `${buildarch}` is the loader's own architecture, and BIOS
//! machines always run the 32-bit `netboot.xyz.kpxe`, so on BIOS the boot script asks the CPU
//! (`cpuid --ext 29`, long mode) and reports `x86_64` for a 64-bit CPU ([`DETECT`]). On UEFI the
//! loader is built for the firmware, so `${buildarch}` is what the firmware runs: `x86_64`,
//! `i386` (32-bit UEFI) or `arm64`.

/// Desktop architectures, in the order the console lists them.
pub const ALL: [&str; 3] = ["x86_64", "aarch64", "i686"];

/// iPXE lines that set `mdm_arch` to the machine's architecture (see the module docs).
pub const DETECT: &str = "set mdm_arch ${buildarch}\n\
iseq ${platform} pcbios && iseq ${buildarch} i386 && cpuid --ext 29 && set mdm_arch x86_64 ||\n";

/// The architecture a name means (`amd64`, `x64`, `arm64`, `i386`, `x86`…); `None` for others.
pub fn normalise(name: &str) -> Option<&'static str> {
    match name.trim().to_ascii_lowercase().as_str() {
        "x86_64" | "amd64" | "x64" => Some("x86_64"),
        "aarch64" | "arm64" => Some("aarch64"),
        "i686" | "i586" | "i386" | "x86" | "ia32" => Some("i686"),
        _ => None,
    }
}

/// How the console and boot screens name an architecture.
pub fn label(arch: &str) -> &'static str {
    match normalise(arch) {
        Some("x86_64") => "x64",
        Some("aarch64") => "Arm64",
        Some("i686") => "x86 (32-bit)",
        _ => "unknown",
    }
}

/// An ISO's architecture from the names in its `EFI/BOOT` folder (`BOOTX64.EFI`,
/// `BOOTAA64.EFI`, `BOOTIA32.EFI`) and, without one, from its kernel path (Debian's
/// `install.amd`, `install.386`, `install.a64`). x64 media often carry a 32-bit UEFI loader too
/// (Rocky), so x64 wins over 32-bit; `None` when nothing says.
pub fn of_media(efi_boot_names: &[String], kernel_path: &str) -> Option<&'static str> {
    let has = |n: &str| efi_boot_names.iter().any(|x| x.eq_ignore_ascii_case(n));
    if has("BOOTX64.EFI") {
        return Some("x86_64");
    }
    if has("BOOTAA64.EFI") {
        return Some("aarch64");
    }
    if has("BOOTIA32.EFI") {
        return Some("i686");
    }
    let k = kernel_path.to_ascii_lowercase();
    if k.contains("install.amd") || k.contains("amd64") || k.contains("x86_64") {
        Some("x86_64")
    } else if k.contains("install.a64") || k.contains("arm64") || k.contains("aarch64") {
        Some("aarch64")
    } else if k.contains("install.386") || k.contains("i386") || k.contains("i686") {
        Some("i686")
    } else {
        None
    }
}

/// Whether an image for `image` installs on a machine that reported `machine` on `platform`
/// (`pcbios` or `efi`). Unknown on either side: yes (images added before this was recorded, and
/// machines last seen by an older boot script). A 32-bit image also fits a 64-bit BIOS machine;
/// UEFI firmware starts only loaders of its own architecture.
pub fn fits(image: Option<&str>, machine: Option<&str>, platform: Option<&str>) -> bool {
    let (Some(i), Some(m)) = (image.and_then(normalise), machine.and_then(normalise)) else {
        return true;
    };
    i == m || (i == "i686" && m == "x86_64" && platform == Some("pcbios"))
}

/// Why an image doesn't fit a machine, for the boot screen and the API; `None` when it does.
pub fn mismatch(
    image: Option<&str>,
    machine: Option<&str>,
    platform: Option<&str>,
) -> Option<String> {
    if fits(image, machine, platform) {
        return None;
    }
    let machine = if platform == Some("efi") && machine.and_then(normalise) == Some("i686") {
        "32-bit UEFI".to_string()
    } else {
        label(machine.unwrap_or_default()).to_string()
    };
    Some(format!(
        "the boot image is for {} but this machine is {machine}",
        label(image.unwrap_or_default()),
    ))
}

/// `processorArchitecture` in a Windows answer file.
pub fn windows_name(arch: Option<&str>) -> &'static str {
    match arch.and_then(normalise) {
        Some("aarch64") => "arm64",
        Some("i686") => "x86",
        _ => "amd64",
    }
}

/// Windows 7, 8 or 8.1 media, by the boot image's `version` (the admin's text, or what the
/// server read from the ISO's `setup.exe` at import: `6.1.7601.17514`). These get the Windows 7
/// agent build (`msi-win7_<arch>`), an answer file without the newer OOBE pages and a first boot
/// that installs the agent's prerequisites (PLAN.md "Windows 7, 8 and 8.1 agent").
pub fn windows_legacy(version: Option<&str>) -> bool {
    let Some(v) = version else { return false };
    let v = v.trim().to_ascii_lowercase();
    let v = v.strip_prefix("windows").unwrap_or(&v).trim_start();
    let mut parts = v.split(|c: char| !c.is_ascii_digit());
    let major: u32 = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    // NT 6.x (Vista 6.0 to 8.1 6.3) or the marketing names 7, 8 and 8.1.
    major == 6 || major == 7 || major == 8
}

/// The edition installed when a profile names none: the Pro edition of the media's Windows, by
/// the boot image's `version` (see [`windows_legacy`]; Windows 11 is NT 10.0 from build 22000).
pub fn default_edition(version: Option<&str>) -> &'static str {
    let v = version.unwrap_or("").trim().to_ascii_lowercase();
    let v = v.strip_prefix("windows").unwrap_or(&v).trim_start();
    let mut n = v
        .split(|c: char| !c.is_ascii_digit())
        .map(|p| p.parse::<u32>().ok());
    let (major, minor, build) = (
        n.next().flatten().unwrap_or(0),
        n.next().flatten(),
        n.next().flatten(),
    );
    match (major, minor) {
        (6, Some(3)) | (8, Some(1)) => "Windows 8.1 Pro",
        (6, Some(2)) | (8, _) => "Windows 8 Pro",
        (6 | 7, _) => "Windows 7 PROFESSIONAL",
        (10, _) if build.is_none_or(|b| b < 22000) => "Windows 10 Pro",
        _ => "Windows 11 Pro",
    }
}

#[cfg(test)]
mod legacy_tests {
    #[test]
    fn default_editions() {
        use super::default_edition as e;
        for (v, want) in [
            (Some("6.1.7601.17514"), "Windows 7 PROFESSIONAL"),
            (Some("Windows 7"), "Windows 7 PROFESSIONAL"),
            (Some("6.3.9600.17415"), "Windows 8.1 Pro"),
            (Some("8"), "Windows 8 Pro"),
            (Some("10.0.18362.1"), "Windows 10 Pro"),
            (Some("10"), "Windows 10 Pro"),
            (Some("10.0.26100.1"), "Windows 11 Pro"),
            (Some("11"), "Windows 11 Pro"),
            (Some("25H2"), "Windows 11 Pro"),
            (None, "Windows 11 Pro"),
        ] {
            assert_eq!(e(v), want, "{v:?}");
        }
    }

    #[test]
    fn windows_legacy_versions() {
        use super::windows_legacy as l;
        for v in [
            "6.1.7601.17514",
            "7",
            "Windows 7 SP1",
            "8.1",
            "6.3.9600",
            "windows 8",
        ] {
            assert!(l(Some(v)), "{v}");
        }
        for v in ["10.0.26100", "11", "Windows 11 24H2", "", "2022"] {
            assert!(!l(Some(v)), "{v}");
        }
        assert!(!l(None));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn media_architecture() {
        let n = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        // Rocky x86_64 carries a 32-bit UEFI loader too.
        assert_eq!(
            of_media(&n(&["BOOTIA32.EFI", "BOOTX64.EFI", "grubx64.efi"]), ""),
            Some("x86_64")
        );
        assert_eq!(
            of_media(&n(&["bootaa64.efi", "grubaa64.efi"]), "casper/vmlinuz"),
            Some("aarch64")
        );
        assert_eq!(of_media(&n(&["bootia32.efi"]), ""), Some("i686"));
        assert_eq!(of_media(&[], "install.386/vmlinuz"), Some("i686"));
        assert_eq!(of_media(&[], "install.a64/vmlinuz"), Some("aarch64"));
        assert_eq!(of_media(&[], "casper/vmlinuz"), None);
    }

    #[test]
    fn what_fits() {
        assert!(fits(Some("x86_64"), Some("x86_64"), Some("efi")));
        assert!(fits(Some("x86_64"), Some("x86_64"), Some("pcbios")));
        assert!(!fits(Some("x86_64"), Some("arm64"), Some("efi")));
        assert!(!fits(Some("aarch64"), Some("x86_64"), Some("efi")));
        // 32-bit images on a 64-bit BIOS PC, not under 64-bit UEFI.
        assert!(fits(Some("i686"), Some("x86_64"), Some("pcbios")));
        assert!(!fits(Some("i686"), Some("x86_64"), Some("efi")));
        // 32-bit UEFI firmware on a 64-bit CPU: only 32-bit loaders start.
        assert!(!fits(Some("x86_64"), Some("i386"), Some("efi")));
        assert!(fits(Some("i686"), Some("i386"), Some("efi")));
        // Unknown on either side.
        assert!(fits(None, Some("arm64"), Some("efi")));
        assert!(fits(Some("x86_64"), None, None));
        assert!(fits(Some("x86_64"), Some("riscv64"), Some("efi")));
        assert_eq!(
            mismatch(Some("x86_64"), Some("arm64"), Some("efi")).as_deref(),
            Some("the boot image is for x64 but this machine is Arm64")
        );
        assert_eq!(
            mismatch(Some("x86_64"), Some("i386"), Some("efi")).as_deref(),
            Some("the boot image is for x64 but this machine is 32-bit UEFI")
        );
    }

    #[test]
    fn names() {
        assert_eq!(windows_name(Some("aarch64")), "arm64");
        assert_eq!(windows_name(Some("i686")), "x86");
        assert_eq!(windows_name(None), "amd64");
        assert_eq!(label("amd64"), "x64");
    }
}
