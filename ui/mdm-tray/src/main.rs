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
//! Options: `--print` writes the status as text and exits; `--info-json` writes the information
//! window's content (status, settings, settings sync, about) as JSON; `--show-menu` and `--details` open
//! the menu or the details view once the first status arrives (lab screenshots).
//! While settings sync is on, the tray keeps `mydm-sync watch` running (`sync_runner`).

mod activity;
mod factors;
mod hidden;
mod icon;
mod info;
mod poll;
mod progress;
mod sso;
mod store;
mod store_native;
mod sync_runner;

#[cfg(windows)]
mod check_win;
#[cfg(windows)]
mod classic;
#[cfg(windows)]
mod crisp;
#[cfg(any(windows, test))]
mod drives;
#[cfg(windows)]
mod elevated_start;
#[cfg(windows)]
mod info_win;
#[cfg(unix)]
mod linux;
#[cfg(windows)]
mod lockscreen;
#[cfg(unix)]
mod native;
#[cfg(unix)]
mod open_page;
#[cfg(windows)]
mod screensaver;
#[cfg(windows)]
mod startup_view;
#[cfg(windows)]
mod toast;
#[cfg(windows)]
mod tray_promote;
#[cfg(windows)]
mod wallpaper;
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
    // Started by the agent over the sign-in screen, as SYSTEM: before anything else is looked at.
    #[cfg(windows)]
    if args.first().map(String::as_str) == Some("--startup-install") {
        return startup_view::run();
    }
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("mydm-tray [--print] [--info-json] [--info <tab>] [--check] [--info-action apply_now|choose:<part>:on|off[:here]] [--show-menu] [--details]\nMyDM status in the notification area / system tray.");
        return std::process::ExitCode::SUCCESS;
    }
    if args.iter().any(|a| a == "--version") {
        use mdm_ui_core::about;
        println!(
            "mydm-tray {}\n{}\nLicense: {} (additional terms in NOTICE)\nSource code: {}",
            about::VERSION,
            about::COPYRIGHT,
            about::LICENCE,
            about::PROJECT_URL
        );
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
    // An icon set's package on standard output: the native Linux apps carry none themselves
    // (mdm-core's `packs-from-tray`).
    #[cfg(unix)]
    if let Some(i) = args.iter().position(|a| a == "--icon-pack") {
        use std::io::Write;
        let pack = args.get(i + 1).and_then(|s| mdm_core::store_icons::pack(s));
        return match pack.map(|p| std::io::stdout().write_all(p)) {
            Some(Ok(())) => std::process::ExitCode::SUCCESS,
            _ => std::process::ExitCode::FAILURE,
        };
    }
    // Open the app store (the web store waits here until its page is closed for a while).
    if args.iter().any(|a| a == "--store") {
        return store::run_standalone();
    }
    if args.iter().any(|a| a == "--signin-security") {
        #[cfg(windows)]
        unsafe {
            win::dpi_aware();
        }
        factors::run_here();
        return std::process::ExitCode::SUCCESS;
    }
    // The information window's content as JSON (the WinUI 3 window, lab checks): names and
    // counts only, as the window shows them.
    if args.iter().any(|a| a == "--info-json") {
        mdm_ui_core::i18n::set_language(&mdm_ui_core::i18n::resolve());
        match serde_json::to_string_pretty(&info::collect()) {
            Ok(j) => println!("{j}"),
            Err(e) => {
                eprintln!("mydm-tray: {e}");
                return std::process::ExitCode::FAILURE;
            }
        }
        return std::process::ExitCode::SUCCESS;
    }
    // The View menu of the WinUI 3 windows: `store=tiles`, `apps=list`, kept for this person.
    if let Some(i) = args.iter().position(|a| a == "--view") {
        let choice = args.get(i + 1).and_then(|v| mdm_ui_core::view::parse(v));
        return match choice.map(|(place, view)| mdm_ui_core::view::save(place, view)) {
            Some(Ok(())) => std::process::ExitCode::SUCCESS,
            _ => std::process::ExitCode::FAILURE,
        };
    }
    // **Refresh** and **Sync now** of the WinUI 3 windows: ask for a check and say how it goes,
    // one JSON object a line (`mdm_ui_core::refresh::Look`), until it is over.
    if args.iter().any(|a| a == "--check") {
        mdm_ui_core::i18n::set_language(&mdm_ui_core::i18n::resolve());
        return if mdm_ui_core::refresh::print() {
            std::process::ExitCode::SUCCESS
        } else {
            std::process::ExitCode::FAILURE
        };
    }
    // A button or switch of the WinUI 3 MyDM window: `apply_now` or
    // `choose:<part>:on|off[:here]`, then exit.
    if let Some(i) = args.iter().position(|a| a == "--info-action") {
        match args.get(i + 1).map(String::as_str) {
            #[cfg(windows)]
            Some("apply_now") => {
                if let Err(e) = mdm_user_sync::providers::shell_layout::apply_now() {
                    eprintln!("mydm-tray: {e:#}");
                    return std::process::ExitCode::FAILURE;
                }
            }
            // A switch of the settings sync tab.
            Some(a) if a.starts_with("choose:") => {
                if !info::choose(a) {
                    return std::process::ExitCode::FAILURE;
                }
            }
            _ => return std::process::ExitCode::FAILURE,
        }
        return std::process::ExitCode::SUCCESS;
    }
    // The MyDM window alone on a tab (lab screenshots; works without a running agent).
    #[cfg(windows)]
    if let Some(i) = args.iter().position(|a| a == "--info") {
        mdm_ui_core::i18n::set_language(&mdm_ui_core::i18n::resolve());
        let tab = args.get(i + 1).map(String::as_str).unwrap_or("status");
        return match info_win::run(tab) {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("mydm-tray: {e:#}");
                std::process::ExitCode::FAILURE
            }
        };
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
    // One round of the sign-in to work apps, printed (lab runs; fingerprints, never a key).
    if args.iter().any(|a| a == "--sso-once") {
        return match sso::once() {
            Ok(v) => {
                println!("{v}");
                std::process::ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("mydm-tray: {e:#}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    // Set the user's lock screen from the branding picture once and exit (lab runs, scripts).
    #[cfg(windows)]
    if args.iter().any(|a| a == "--apply-branding") {
        println!("lock screen: {}", lockscreen::sync());
        println!("wallpaper: {}", wallpaper::sync());
        return std::process::ExitCode::SUCCESS;
    }
    // MyDM's launcher for apps the policy lets start as administrator (docs/design/app-elevation.md).
    #[cfg(windows)]
    if let Some(i) = args
        .iter()
        .position(|a| a == mdm_core::app_elevation::LAUNCHER_ARG)
    {
        return elevated_start::run(args[i + 1..].to_vec());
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
    // Lab screenshots: the MyDM password dialog, without an agent.
    #[cfg(windows)]
    if args.iter().any(|a| a == "--preview-password-dialog") {
        println!("{}", win::preview_password_dialog());
        return std::process::ExitCode::SUCCESS;
    }
    let opts = Options {
        show_menu: args.iter().any(|a| a == "--show-menu"),
        details: args.iter().any(|a| a == "--details"),
    };
    // Signed in to work apps: the state for the menu and the browsers' certificate.
    sso::start();
    // `mydm-sync watch` while settings sync is on.
    sync_runner::start();
    #[cfg(windows)]
    let r = win::run(opts);
    #[cfg(unix)]
    let r = linux::run(opts);
    sync_runner::stop();
    match r {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("mydm-tray: {e:#}");
            std::process::ExitCode::FAILURE
        }
    }
}
