#![cfg_attr(windows, windows_subsystem = "windows")]
// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `mydm-tray` (cargo package `mdm-tray`): the MyDM icon in the notification area (Windows) or the StatusNotifierItem tray
//! (Linux: KDE Plasma, Xfce, Cinnamon, MATE, Budgie, and GNOME with the AppIndicator extension)
//! (PLAN.md, "Optional settings view and app store": tray icon with menu).
//!
//! It runs as the signed-in user, started at sign-in (Windows: the `Run` key the MSI writes;
//! Linux: `/etc/xdg/autostart/mydm-tray.desktop`), and talks to the agent service only over its
//! local socket (`mdm-ui-core`). It shows whether the device meets policy, when it last synced,
//! each setting's state, and offers "Sync now" (when the admin allows it) and a details view.
//! It holds no secret and needs no admin rights.
//!
//! Options: `--print` writes the status as text and exits; `--show-menu` and `--details` open
//! the menu or the details view once the first status arrives (lab screenshots).

mod icon;
mod poll;
mod progress;
mod store;

#[cfg(unix)]
mod linux;
#[cfg(windows)]
mod lockscreen;
#[cfg(windows)]
mod screensaver;
#[cfg(windows)]
mod toast;
#[cfg(windows)]
mod win;

pub struct Options {
    pub show_menu: bool,
    pub details: bool,
}

fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // Copied as MyDM.scr by desktop.branding@1: Windows starts it as the screensaver.
    #[cfg(windows)]
    if let Some(m) = std::env::current_exe()
        .ok()
        .and_then(|e| screensaver::mode(&e, &args))
    {
        return screensaver::run(m);
    }
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("mydm-tray [--print] [--show-menu] [--details]\nMyDM status in the notification area / system tray.");
        return std::process::ExitCode::SUCCESS;
    }
    if args.iter().any(|a| a == "--version") {
        println!("mydm-tray {}", env!("CARGO_PKG_VERSION"));
        return std::process::ExitCode::SUCCESS;
    }
    // The words of the app store in the user's language, as JSON (the WinUI 3 store reads them).
    if args.iter().any(|a| a == "--store-strings") {
        mdm_ui_core::i18n::set_language(&mdm_ui_core::i18n::resolve());
        println!(
            "{}",
            serde_json::Value::Object(mdm_ui_core::store::strings())
        );
        return std::process::ExitCode::SUCCESS;
    }
    // Open the app store (the web store waits here until its page is closed for a while).
    if args.iter().any(|a| a == "--store") {
        return store::run_standalone();
    }
    if args.iter().any(|a| a == "--print") {
        let s = mdm_ui_core::Client::connect().and_then(|mut c| c.status());
        print!(
            "{}",
            mdm_ui_core::text::details(s.as_ref().ok(), chrono::Utc::now())
        );
        if let Err(e) = s {
            eprintln!("mydm-tray: {e:#}");
            return std::process::ExitCode::FAILURE;
        }
        return std::process::ExitCode::SUCCESS;
    }
    // Set the user's lock screen from the branding picture once and exit (lab runs, scripts).
    #[cfg(windows)]
    if args.iter().any(|a| a == "--apply-branding") {
        println!("{}", lockscreen::sync());
        return std::process::ExitCode::SUCCESS;
    }
    // The right-click entry "Run as administrator (ask IT)": ask, wait, open or queue.
    #[cfg(windows)]
    if let Some(i) = args.iter().position(|a| a == "--run-as-admin") {
        let rest: Vec<String> = args[i + 1..].to_vec();
        if rest.is_empty() {
            return std::process::ExitCode::FAILURE;
        }
        return win::run_as_admin(rest);
    }
    // Lab screenshots: the admin rights request dialog with sample limits, without an agent.
    #[cfg(windows)]
    if args.iter().any(|a| a == "--preview-admin-dialog") {
        let r = win::preview_admin_dialog();
        println!("{r:?}");
        return std::process::ExitCode::SUCCESS;
    }
    // Lab screenshots: the startup PIN dialog, without an agent (prints only whether one was typed).
    #[cfg(windows)]
    if args.iter().any(|a| a == "--preview-pin-dialog") {
        println!("{}", win::preview_pin_dialog().is_some());
        return std::process::ExitCode::SUCCESS;
    }
    let opts = Options {
        show_menu: args.iter().any(|a| a == "--show-menu"),
        details: args.iter().any(|a| a == "--details"),
    };
    #[cfg(windows)]
    let r = win::run(opts);
    #[cfg(unix)]
    let r = linux::run(opts);
    match r {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("mydm-tray: {e:#}");
            std::process::ExitCode::FAILURE
        }
    }
}
