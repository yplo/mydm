// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Aero on Windows 7 (owner, 5 Dec 2026: "Run winsat to enable aero on first run").
//!
//! Windows 7 turns the Aero look on only once the Windows Experience Index rates the graphics at
//! 3 or more, and it rates them only at Setup or when someone runs the assessment. A network
//! install (MyDM's first boot runs `winsat formal` once) or a WDDM display driver that arrives
//! later (VMware Tools, a vendor driver from MyDM) leaves the old rating of 1 and the basic look.
//! So on Windows 7 the agent checks once per start: when the graphics score is below 3 and the
//! display driver isn't one it already assessed, it runs `winsat formal` in the background and
//! restarts the Desktop Window Manager (`uxsms`), which turns Aero on for signed-in people too.
//! The Standard VGA driver (no WDDM) is skipped: no rating makes Aero possible there.
//! State: `aero-assessed` in the agent's directory (the driver it last assessed).

use crate::sys::Sys;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

const WINDOWS_7: u32 = 7601;
const MARKER: &str = "aero-assessed";
/// Graphics score, adapter name and driver version, `|`-separated (PowerShell 2.0 and later).
const QUERY: &str = "$s = (Get-WmiObject Win32_WinSAT).GraphicsScore; \
    $v = Get-WmiObject Win32_VideoController | Select-Object -First 1; \
    [string]$s + '|' + $v.Name + '|' + $v.DriverVersion";
/// Assess, then restart the Desktop Window Manager so the new rating takes effect.
const ASSESS: &str = "winsat formal -restart clean & net stop uxsms & net start uxsms";

static CHECKED: AtomicBool = AtomicBool::new(false);

/// What to do with the answer of [`QUERY`]: `Some(driver)` to assess (and remember `driver`).
fn decide(answer: &str, assessed: Option<&str>) -> Option<String> {
    let mut parts = answer.trim().splitn(3, '|');
    let score: f64 = parts.next()?.trim().parse().unwrap_or(0.0);
    let name = parts.next()?.trim();
    let version = parts.next().unwrap_or("").trim();
    if score >= 3.0 || name.is_empty() || name.to_ascii_lowercase().contains("standard vga") {
        return None;
    }
    let driver = format!("{name} {version}");
    (assessed.map(str::trim) != Some(driver.as_str())).then_some(driver)
}

/// Once per agent start, on Windows 7 only. Never fails the round: problems are logged.
pub fn check(sys: &dyn Sys, dir: &Path) {
    if crate::winver::build(sys) != WINDOWS_7 || CHECKED.swap(true, Ordering::SeqCst) {
        return;
    }
    let answer = match sys.run(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", QUERY],
    ) {
        Ok(o) if o.ok() => o.stdout,
        Ok(o) => return tracing::debug!(stderr = %o.stderr, "graphics rating not readable"),
        Err(e) => return tracing::debug!(error = %e, "graphics rating not readable"),
    };
    let marker = dir.join(MARKER);
    let assessed = sys.read_string(&marker).ok().flatten();
    let Some(driver) = decide(&answer, assessed.as_deref()) else {
        return;
    };
    if let Err(e) = sys.write(&marker, driver.as_bytes(), 0o644) {
        return tracing::warn!(error = %e, "recording the graphics assessment");
    }
    tracing::info!(%driver, "rating the graphics so Windows 7 can turn Aero on");
    // Not waited for: it takes minutes and keeps the output it inherits, hence `run_spawning`.
    // No window title for `start`: without quotes it takes one for the program, and its error
    // message, which nobody sees in a service, held up the round for good.
    let args = ["/c", "start", "/min", "cmd.exe", "/c", ASSESS];
    if let Err(e) = sys.run_spawning("cmd.exe", &args) {
        tracing::warn!(error = %e, "starting winsat");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assesses_a_new_wddm_driver_once_while_the_score_is_low() {
        let vmware = "1|VMware SVGA 3D|8.17.3.5";
        assert_eq!(
            decide(vmware, None).as_deref(),
            Some("VMware SVGA 3D 8.17.3.5")
        );
        // Already assessed with this driver: not again (the score stays low on weak hardware).
        assert_eq!(decide(vmware, Some("VMware SVGA 3D 8.17.3.5\n")), None);
        // A newer driver: once more.
        assert!(decide("1|VMware SVGA 3D|8.17.3.6", Some("VMware SVGA 3D 8.17.3.5")).is_some());
        // Rated well already, or the basic VGA driver, or nothing readable.
        assert_eq!(decide("5.9|NVIDIA GeForce|30.0", None), None);
        assert_eq!(
            decide("1|Standard VGA Graphics Adapter|6.1.7600.16385", None),
            None
        );
        assert_eq!(decide("", None), None);
    }
}
