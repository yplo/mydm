// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Linux: show a page of the tray's own server (`store.rs`), the App Store or the MyDM window.
//!
//! An app window of Edge or Chromium where there is one, else the default browser. A desktop may
//! have neither (Ubuntu with its Firefox snap removed): `xdg-open` then starts, fails and shows
//! nothing. So a start counts only when the program doesn't fail right away, and the page opens
//! in a window of the desktop's own WebKitGTK instead (`store/window.py`).

use anyhow::{bail, Context, Result};
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const WINDOW: &str = include_str!("store/window.py");
/// How long a program may take to fail. One that still runs then is taken as started.
const FAILS_WITHIN: Duration = Duration::from_secs(4);

/// Show `url` (may wait up to a few seconds: not for a thread that draws). `app` is the .desktop
/// file the window belongs to, `title` its first title.
pub fn open(url: &str, app: &str, title: &str) -> Result<()> {
    for b in [
        "microsoft-edge",
        "google-chrome",
        "google-chrome-stable",
        "chromium",
        "chromium-browser",
    ] {
        let mut c = Command::new(b);
        c.args([&format!("--app={url}"), "--start-maximized"]);
        if start(&mut c, None).is_ok() {
            return Ok(());
        }
    }
    if start(Command::new("xdg-open").arg(url), None).is_ok() {
        return Ok(());
    }
    // -I: nothing from the current folder or the person's own Python packages.
    let mut c = Command::new("python3");
    c.args(["-I", "-c", WINDOW, app, title]);
    start(&mut c, Some(url)).context("no web browser and no WebKitGTK")
}

/// Start a program and give it `FAILS_WITHIN` to fail. `input` goes to its standard input.
pub fn start(c: &mut Command, input: Option<&str>) -> Result<()> {
    c.stdin(if input.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    let mut child = c.spawn()?;
    if let (Some(text), Some(mut pipe)) = (input, child.stdin.take()) {
        // A program that ended already is noticed below.
        let _ = writeln!(pipe, "{text}");
    }
    let since = Instant::now();
    while since.elapsed() < FAILS_WITHIN {
        if let Some(s) = child.try_wait()? {
            if s.success() {
                return Ok(());
            }
            bail!("{} ended with {s}", c.get_program().to_string_lossy());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    // Wait for its end somewhere, or it stays behind as a zombie.
    std::thread::spawn(move || child.wait());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_that_fails_was_not_started() {
        assert!(start(&mut Command::new("false"), None).is_err());
        assert!(start(&mut Command::new("mydm-no-such-program"), None).is_err());
        assert!(start(&mut Command::new("true"), None).is_ok());
    }

    #[test]
    fn a_program_that_keeps_running_counts_as_started() {
        assert!(start(Command::new("sleep").arg("5"), None).is_ok());
    }

    #[test]
    fn the_address_goes_in_on_standard_input() {
        let mut c = Command::new("sh");
        c.args(["-c", "read -r a && [ \"$a\" = http://127.0.0.1:1/x ]"]);
        assert!(start(&mut c, Some("http://127.0.0.1:1/x")).is_ok());
    }
}
