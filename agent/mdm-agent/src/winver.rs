// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Which Windows release the agent runs on, so settings an older Windows can't carry out are
//! reported `unsupported` instead of failing (PLAN.md "Windows 7, 8 and 8.1 agent").
//!
//! The agent for Windows 7 SP1, 8 and 8.1 is a separate build (Rust's `*-win7-windows-msvc`
//! targets, package keys `msi-win7_<arch>`), because Rust's standard library on the normal
//! Windows targets needs Windows 10. The plugins are the same; what differs is checked here at
//! run time, so the same build also does as much as it can on a newer Windows.

use crate::sys::{RegValue, Sys};
use mdm_core::Platform;

/// First build of Windows 10.
pub const WINDOWS_10: u32 = 10240;

/// `CurrentBuildNumber` of the running Windows; 0 when it can't be read (or off Windows).
pub fn build(sys: &dyn Sys) -> u32 {
    if sys.platform() != Platform::Windows {
        return 0;
    }
    match sys.reg_get(
        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        "CurrentBuildNumber",
    ) {
        Ok(Some(RegValue::String(s))) => s.trim().parse().unwrap_or(0),
        _ => 0,
    }
}

/// Windows 7, 8 or 8.1 (a build we know is older than Windows 10). An unreadable build counts as
/// a current Windows, so nothing is turned off by mistake.
pub fn legacy(sys: &dyn Sys) -> bool {
    (1..WINDOWS_10).contains(&build(sys))
}

/// Plain name of an older Windows build.
pub fn name(build: u32) -> &'static str {
    match build {
        0 => "an unknown Windows",
        b if b < 7600 => "Windows Vista or older",
        b if b < 9200 => "Windows 7",
        b if b < 9600 => "Windows 8",
        b if b < WINDOWS_10 => "Windows 8.1",
        _ => "Windows 10 or later",
    }
}

/// The `unsupported` reason for a setting that needs Windows 10, or `None` where it can run.
pub fn needs_windows_10(sys: &dyn Sys) -> Option<String> {
    let b = build(sys);
    (1..WINDOWS_10).contains(&b).then(|| {
        format!(
            "needs Windows 10 or later (this device runs {}, build {b})",
            name(b)
        )
    })
}

/// Make a fake Windows report `build` (tests).
pub fn fake_build(sys: &crate::sys::FakeSys, build: u32) {
    sys.reg_set(
        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        "CurrentBuildNumber",
        &RegValue::String(build.to_string()),
    )
    .unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;

    #[test]
    fn builds() {
        let sys = FakeSys::new(Platform::Windows);
        assert_eq!(build(&sys), 0);
        assert!(!legacy(&sys), "an unreadable build is not legacy");
        assert!(needs_windows_10(&sys).is_none());
        fake_build(&sys, 7601);
        assert!(legacy(&sys));
        assert_eq!(
            needs_windows_10(&sys).unwrap(),
            "needs Windows 10 or later (this device runs Windows 7, build 7601)"
        );
        fake_build(&sys, 9600);
        assert_eq!(name(build(&sys)), "Windows 8.1");
        fake_build(&sys, 26100);
        assert!(!legacy(&sys));
        let linux = FakeSys::new(Platform::Linux);
        assert!(!legacy(&linux));
    }
}
