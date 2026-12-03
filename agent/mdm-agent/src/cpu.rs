// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The device's own processor architecture, for packages built for another CPU
//! (`mdm_core::arch`). Not the agent's: an x64 agent under Windows on Arm's emulation, or a
//! 32-bit agent on 64-bit Windows, must still answer for the machine.
//!
//! - Windows: the system-wide `PROCESSOR_ARCHITECTURE` in the registry (`AMD64`, `ARM64`, `x86`),
//!   which emulation doesn't change.
//! - Linux: the kernel's machine name (`uname -m`).

use crate::sys::{RegValue, Sys};
use mdm_core::Platform;
use serde_json::Value;

const ENV_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment";

/// The architecture as the OS names it; `None` when it can't be read (then nothing is held back).
pub fn native(sys: &dyn Sys) -> Option<String> {
    match sys.platform() {
        Platform::Windows => match sys.reg_get(ENV_KEY, "PROCESSOR_ARCHITECTURE") {
            Ok(Some(RegValue::String(s) | RegValue::ExpandString(s))) => Some(s),
            _ => None,
        },
        _ => sys
            .run("uname", &["-m"])
            .ok()
            .filter(|o| o.code == 0)
            .map(|o| o.stdout.trim().to_string())
            .filter(|s| !s.is_empty()),
    }
}

/// The device's architecture, read once per process from the real OS.
pub fn this_device() -> Option<String> {
    static A: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    A.get_or_init(|| native(&crate::sys::OsSys::new())).clone()
}

/// Why a desktop app setting's package doesn't run on this device (`None`: it does, or the
/// device's CPU is unknown).
pub fn mismatch(sys: &dyn Sys, value: &Value) -> Option<String> {
    if mdm_core::arch::of(value).is_empty() {
        return None;
    }
    let device = native(sys)?;
    mdm_core::arch::mismatch(sys.platform(), &device, value)
}

/// [`mismatch`] on this device, for code that has no `Sys` (content cache, app store).
pub fn fits_here(value: &Value) -> bool {
    let package = mdm_core::arch::of(value);
    if package.is_empty() {
        return true;
    }
    let platform = if cfg!(windows) {
        Platform::Windows
    } else {
        Platform::Linux
    };
    this_device().is_none_or(|d| mdm_core::arch::runs_on(platform, &d, &package))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;
    use serde_json::json;

    #[test]
    fn reads_the_machine_not_the_process() {
        let w = FakeSys::new(Platform::Windows);
        assert_eq!(native(&w), None);
        w.reg_set(
            ENV_KEY,
            "PROCESSOR_ARCHITECTURE",
            &RegValue::String("ARM64".into()),
        )
        .unwrap();
        assert_eq!(native(&w).as_deref(), Some("ARM64"));
        let arm = json!({"mdm": {"architectures": ["aarch64"]}});
        let x64 = json!({"mdm": {"architectures": ["x86_64"]}});
        assert!(mismatch(&w, &arm).is_none());
        assert!(mismatch(&w, &x64).is_none(), "Windows on Arm runs x64");

        let l = FakeSys::new(Platform::Linux);
        l.answer("uname -m", 0, "aarch64\n");
        assert!(mismatch(&l, &arm).is_none());
        assert_eq!(
            mismatch(&l, &x64).as_deref(),
            Some("built for x86_64; this device's processor is aarch64")
        );
        assert!(mismatch(&l, &json!({"mdm": {}})).is_none());
    }
}
