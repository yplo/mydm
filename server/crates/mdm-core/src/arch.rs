// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Which processor architectures an app package runs on (PLAN.md, "App catalog": packages for
//! another CPU). Shared by the server, which writes each package's architectures into the setting
//! when it publishes a policy, and the agents, which skip a package that isn't for their CPU.
//!
//! Desktop settings (`desktop.applications@1`, `desktop.store_app@1`, `desktop.app_upgrade@1`)
//! carry `mdm.architectures`: `x86_64`, `aarch64` or `i686`. Android settings
//! (`android.applications@1`) carry `mdm.abis`: the APK's native code ABIs (`arm64-v8a`,
//! `armeabi-v7a`, `x86_64`, `x86`). A missing or empty list means "runs everywhere" (packages
//! without native code, `noarch` / `all` packages, and policies from older servers), and values a
//! reader doesn't know are ignored (must-ignore), so a list of only unknown values also runs
//! everywhere. Agents older than this field ignore it and try the install as before.
//!
//! The device side of the check (`android/core` `Abis.java` mirrors [`android_runs_on`]):
//! - Windows runs x86 programs everywhere, and x64 programs on Arm64 too (Windows 11's
//!   emulation). An Arm64 package runs only on Arm64.
//! - Linux runs packages of the device's own architecture only (no multiarch).
//! - Android runs an APK when one of its ABIs is in the device's supported ABIs
//!   (`Build.SUPPORTED_ABIS`, which lists the 32-bit ABIs a 64-bit device also runs).

use crate::Platform;
use serde_json::Value;

pub const X86_64: &str = "x86_64";
pub const AARCH64: &str = "aarch64";
pub const I686: &str = "i686";
/// Every desktop architecture, in the order the console lists them.
pub const DESKTOP: [&str; 3] = [X86_64, AARCH64, I686];

/// The desktop architecture a name means: from packages (`amd64`, `arm64`, `i386`, MSI's `x64`,
/// `Arm64`, `Intel`), feeds (winget `x64`, `x86`, `arm64`) and the OS (`uname -m`, Windows'
/// `PROCESSOR_ARCHITECTURE`). `Some("any")` for architecture-free packages (`noarch`, `all`,
/// `neutral`); `None` for names it doesn't know (Itanium, 32-bit Arm, …).
pub fn normalise(name: &str) -> Option<&'static str> {
    match name.trim().to_ascii_lowercase().as_str() {
        "x86_64" | "amd64" | "x64" | "x86-64" | "em64t" => Some(X86_64),
        "aarch64" | "arm64" => Some(AARCH64),
        "i686" | "i586" | "i486" | "i386" | "x86" | "intel" | "ia32" => Some(I686),
        "noarch" | "all" | "any" | "neutral" => Some("any"),
        _ => None,
    }
}

/// The `mdm.architectures` list for a package built for `name`: empty when it runs everywhere or
/// the name is unknown (then the agent doesn't hold it back).
pub fn list_for(name: Option<&str>) -> Vec<String> {
    match name.and_then(normalise) {
        Some("any") | None => vec![],
        Some(a) => vec![a.to_string()],
    }
}

/// The known desktop architectures of a setting value's `mdm.architectures`.
pub fn of(value: &Value) -> Vec<&'static str> {
    let mut out = vec![];
    for a in value
        .pointer("/mdm/architectures")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        match normalise(a) {
            Some("any") => return vec![],
            Some(n) if !out.contains(&n) => out.push(n),
            _ => {}
        }
    }
    out
}

/// Architectures a device of `device` architecture runs packages of, on `platform`.
pub fn runs(platform: Platform, device: &str) -> Vec<&'static str> {
    match (platform, normalise(device)) {
        (Platform::Windows, Some(X86_64)) => vec![X86_64, I686],
        (Platform::Windows, Some(AARCH64)) => vec![AARCH64, X86_64, I686],
        (_, Some("any")) | (_, None) => vec![],
        (_, Some(a)) => vec![a],
    }
}

/// Whether a package for `package` architectures (empty: any) runs on a `platform` device whose
/// CPU is `device` (as the OS names it; unknown: yes).
pub fn runs_on(platform: Platform, device: &str, package: &[&str]) -> bool {
    if package.is_empty() {
        return true;
    }
    let ok = runs(platform, device);
    ok.is_empty() || package.iter().any(|p| ok.contains(p))
}

/// Why a package doesn't run here, for reports and the console: `None` when it does.
pub fn mismatch(platform: Platform, device: &str, value: &Value) -> Option<String> {
    let package = of(value);
    if runs_on(platform, device, &package) {
        return None;
    }
    Some(format!(
        "built for {}; this device's processor is {}",
        package.join(", "),
        normalise(device).unwrap_or(device)
    ))
}

/// The ABIs of an Android setting value's `mdm.abis`.
pub fn abis_of(value: &Value) -> Vec<&str> {
    value
        .pointer("/mdm/abis")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect()
}

/// Known Android ABIs (an APK's `lib/<abi>/` folders).
pub const ANDROID_ABIS: [&str; 6] = [
    "arm64-v8a",
    "armeabi-v7a",
    "armeabi",
    "x86_64",
    "x86",
    "riscv64",
];

/// Whether an APK with native code for `apk` ABIs (empty: none, runs everywhere) runs on a device
/// supporting `device` ABIs (empty: unknown, yes). Unknown ABI names in the APK list are ignored.
pub fn android_runs_on(device: &[&str], apk: &[&str]) -> bool {
    let known: Vec<&&str> = apk.iter().filter(|a| ANDROID_ABIS.contains(a)).collect();
    known.is_empty() || device.is_empty() || known.iter().any(|a| device.contains(a))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn names_from_packages_feeds_and_the_os() {
        for (n, want) in [
            ("amd64", Some(X86_64)),
            ("x64", Some(X86_64)),
            ("AMD64", Some(X86_64)),
            ("Arm64", Some(AARCH64)),
            ("ARM64", Some(AARCH64)),
            ("aarch64", Some(AARCH64)),
            ("Intel", Some(I686)),
            ("i386", Some(I686)),
            ("x86", Some(I686)),
            ("noarch", Some("any")),
            ("all", Some("any")),
            ("neutral", Some("any")),
            ("Intel64", None),
            ("armhf", None),
        ] {
            assert_eq!(normalise(n), want, "{n}");
        }
        assert_eq!(list_for(Some("amd64")), ["x86_64"]);
        assert!(list_for(Some("noarch")).is_empty());
        assert!(list_for(None).is_empty());
    }

    #[test]
    fn windows_emulates_older_architectures() {
        let w = Platform::Windows;
        assert!(runs_on(w, "x86_64", &[I686]));
        assert!(runs_on(w, "AMD64", &[X86_64]));
        assert!(!runs_on(w, "AMD64", &[AARCH64]));
        assert!(runs_on(w, "ARM64", &[X86_64]));
        assert!(runs_on(w, "ARM64", &[I686]));
        assert!(!runs_on(w, "x86", &[X86_64]));
        assert!(runs_on(w, "x86", &[I686, X86_64]));
    }

    #[test]
    fn linux_runs_its_own_architecture_only() {
        let l = Platform::Linux;
        assert!(runs_on(l, "x86_64", &[X86_64]));
        assert!(!runs_on(l, "x86_64", &[I686]));
        assert!(!runs_on(l, "aarch64", &[X86_64]));
        assert!(runs_on(l, "aarch64", &[AARCH64]));
        // Unknown device CPU or a package for any: not held back.
        assert!(runs_on(l, "riscv64", &[X86_64]));
        assert!(runs_on(l, "aarch64", &[]));
    }

    #[test]
    fn setting_values_and_must_ignore() {
        let v = json!({"mdm": {"architectures": ["x86_64"]}});
        assert_eq!(of(&v), [X86_64]);
        assert_eq!(
            mismatch(Platform::Linux, "aarch64", &v).as_deref(),
            Some("built for x86_64; this device's processor is aarch64")
        );
        assert!(mismatch(Platform::Linux, "x86_64", &v).is_none());
        // Older servers: no field. Newer values: ignored.
        assert!(of(&json!({"mdm": {}})).is_empty());
        assert!(of(&json!({"mdm": {"architectures": ["loongarch64"]}})).is_empty());
        assert!(mismatch(
            Platform::Linux,
            "aarch64",
            &json!({"mdm": {"architectures": ["loongarch64"]}})
        )
        .is_none());
        assert!(of(&json!({"mdm": {"architectures": ["x86_64", "noarch"]}})).is_empty());
    }

    #[test]
    fn android_abis() {
        let phone = ["arm64-v8a", "armeabi-v7a", "armeabi"];
        let emulator = ["x86_64", "x86"];
        assert!(android_runs_on(&phone, &[]));
        assert!(android_runs_on(&phone, &["armeabi-v7a"]));
        assert!(!android_runs_on(&emulator, &["arm64-v8a"]));
        assert!(android_runs_on(&emulator, &["arm64-v8a", "x86_64"]));
        assert!(android_runs_on(&emulator, &["mips2077"]));
        assert!(android_runs_on(&[], &["arm64-v8a"]));
        let v = json!({"mdm": {"abis": ["x86"]}});
        assert_eq!(abis_of(&v), ["x86"]);
    }
}
