// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Linux: a StatusNotifierItem over D-Bus (ksni, pure Rust, no GTK), shown by KDE Plasma, Xfce,
//! Cinnamon, MATE, Budgie, and by GNOME with the AppIndicator extension (Ubuntu turns it on; the
//! packages recommend it elsewhere). Desktop notifications go through
//! org.freedesktop.Notifications; the details view is a dialog from kdialog (KDE) or zenity (GNOME
//! and others) when one is installed, else a notification.
//!
//! The menu is `mdm_ui_core::menu`, the same model Windows draws. The tray waits for a tray host
//! instead of giving up: at sign-in it often starts before Plasma's or GNOME's watcher, and on GNOME
//! without the extension it says once how to get the icon and stays reachable through the
//! applications menu entry ("MyDM", `mydm-tray --details`).

use crate::poll::{self, Cmd, Event};
use crate::{icon, Options};
use anyhow::{Context, Result};
use futures_util::StreamExt;
use ksni::menu::{StandardItem, SubMenu};
use ksni::{MenuItem, OfflineReason, ToolTip, TrayMethods};
use mdm_core::local::{AdminAccess, Status, UpdatePrompt};
use mdm_ui_core::i18n::{tr, trf};
use mdm_ui_core::menu::{self, Action, Entry};
use mdm_ui_core::{prompt, text};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::time::Duration;

type Note = (String, String, bool);

/// How long a tray host may take to appear before the user is told there is none.
const NO_HOST_AFTER: Duration = Duration::from_secs(45);

/// How often to look whether the tray host still lists the icon.
const ICON_CHECK: Duration = Duration::from_secs(15);
const WATCHER: &str = "org.kde.StatusNotifierWatcher";

struct MdmTray {
    status: Option<Status>,
    /// Temporary admin rights (`None` from an agent that doesn't offer them).
    admin: Option<AdminAccess>,
    cmds: Sender<Cmd>,
    notes: tokio::sync::mpsc::UnboundedSender<Note>,
    /// A StatusNotifierWatcher (tray host) is on the bus.
    host: Arc<AtomicBool>,
}

impl MdmTray {
    /// The information window (the desktop's own app, else a page the tray serves, `info.rs`); the plain details dialog where
    /// no browser can be opened.
    fn show_info(&self, tab: &str) {
        let tab = tab.to_string();
        let status = self.status.clone();
        let cmds = self.cmds.clone();
        let notes = self.notes.clone();
        // On its own thread: finding out that there is no browser takes a moment.
        std::thread::spawn(move || {
            let Err(e) = crate::store::open_info(Some(cmds.clone()), &tab) else {
                return;
            };
            eprintln!("mydm-tray: {e:#}");
            if details_dialog(status.as_ref()) {
                let _ = cmds.send(Cmd::SyncNow);
            } else if !have_dialog_tool() {
                let (head, body) = details_text(status.as_ref());
                let _ = notes.send((head, body, false));
            }
        });
    }

    fn run(&mut self, a: &Action) {
        match a {
            Action::SyncNow => {
                let _ = self.cmds.send(Cmd::SyncNow);
            }
            Action::OpenStore => {
                let cmds = self.cmds.clone();
                std::thread::spawn(move || {
                    if let Err(e) = crate::store::open(cmds) {
                        eprintln!("mydm-tray: {e:#}");
                        store_needs_browser();
                    }
                });
            }
            Action::Details => self.show_info("status"),
            Action::About => self.show_info("about"),
            Action::Hide => {
                crate::hidden::set();
                let _ = self.cmds.send(Cmd::Quit);
            }
            Action::Open(link) if menu::safe_link(link) => {
                // The desktop's mail app or browser; the link is one argument, never a shell line.
                let _ = std::process::Command::new("xdg-open").arg(link).spawn();
            }
            Action::Open(_) => {}
            // Drawn as a duration submenu (see `draw`); each duration calls `request_admin`.
            Action::RequestAdmin => {}
            Action::EndAdmin => {
                let _ = self.cmds.send(Cmd::AdminEnd);
            }
            Action::SetStartupPin => {
                if let Some(n) = self.status.as_ref().and_then(|s| s.startup_pin.clone()) {
                    set_pin(self.cmds.clone(), self.notes.clone(), n);
                }
            }
            Action::SigninSecurity => crate::factors::open(),
            Action::TroubleshootConnection => {
                let _ = self.cmds.send(Cmd::NetworkCheck);
            }
            // Windows only.
            Action::OpenRemovalTool(_) => {}
            Action::OpenApps(link) => {
                if menu::safe_link(link) {
                    let _ = std::process::Command::new("xdg-open").arg(link).spawn();
                }
            }
            Action::SsoSignin => crate::sso::sign_in(),
            Action::SsoSignout => crate::sso::sign_out(),
            Action::ChangeStartupPin => {
                if let Some(n) = self
                    .status
                    .as_ref()
                    .and_then(|s| s.startup_pin_change.clone())
                {
                    change_pin(self.cmds.clone(), self.notes.clone(), n);
                }
            }
            Action::ChangePassword => {
                let mydm = self
                    .status
                    .as_ref()
                    .is_some_and(|s| s.password_change.is_some());
                change_password(self.cmds.clone(), self.notes.clone(), mydm);
            }
            Action::RequestRemoval => {
                let instructions = self
                    .status
                    .as_ref()
                    .and_then(|s| s.removal.as_ref())
                    .and_then(|r| r.instructions.clone());
                request_removal(self.cmds.clone(), self.notes.clone(), instructions);
            }
            Action::WithdrawRemoval => {
                let _ = self.cmds.send(Cmd::WithdrawRemoval);
            }
            Action::AnswerPrompt { id, later } => {
                let _ = self.cmds.send(Cmd::AnswerPrompt {
                    id: id.clone(),
                    later: later.clone(),
                    others_ok: false,
                });
            }
            // ksni redraws the menu and tooltip after the callback returns.
            Action::SetLanguage(tag) => {
                let _ = mdm_ui_core::i18n::choose(*tag);
            }
            Action::BlockedApp(id) => {
                let list = self.status.as_ref().and_then(|s| s.blocked.clone());
                if let Some(list) = list {
                    if let Some(item) = list.items.iter().find(|i| &i.id == id).cloned() {
                        block_dialog(self.cmds.clone(), self.notes.clone(), item, list);
                    }
                }
            }
        }
    }
}

/// App control: what was blocked and why, with Request approval when the policy allows it
/// (kdialog on KDE, zenity elsewhere). Runs on its own thread.
fn block_dialog(
    cmds: Sender<Cmd>,
    notes: tokio::sync::mpsc::UnboundedSender<Note>,
    item: mdm_core::app_control::BlockedItem,
    list: mdm_core::app_control::BlockedList,
) {
    std::thread::spawn(move || {
        let title = tr("MyDM: app blocked");
        let mut body = text::blocked_reason(&item);
        if let Some(m) = list.message.as_deref().filter(|m| !m.trim().is_empty()) {
            body.push_str("\n\n");
            body.push_str(m.trim());
        }
        if let Some(r) = &item.request {
            body.push_str("\n\n");
            body.push_str(&text::request_state(r));
        }
        let can = text::can_request(&list, &item);
        let Some(tool) = dialog_tool() else {
            let _ = notes.send((tr("App blocked"), body, true));
            return;
        };
        let run = |args: &[&str]| {
            let mut c = std::process::Command::new(tool);
            if !utf8_locale() {
                c.env("LC_ALL", "C.UTF-8");
            }
            c.args(args).output()
        };
        let request_label = tr("Request approval");
        let close_label = tr("Close");
        let asked = if can {
            if tool == "kdialog" {
                run(&[
                    "--title",
                    &title,
                    "--yes-label",
                    &request_label,
                    "--no-label",
                    &close_label,
                    "--warningyesno",
                    &body,
                ])
            } else {
                run(&[
                    "--question",
                    "--title",
                    &title,
                    "--width",
                    "460",
                    "--ok-label",
                    &request_label,
                    "--cancel-label",
                    &close_label,
                    "--text",
                    &body,
                ])
            }
            .is_ok_and(|o| o.status.success())
        } else {
            let _ = if tool == "kdialog" {
                run(&["--title", &title, "--sorry", &body])
            } else {
                run(&[
                    "--warning",
                    "--title",
                    &title,
                    "--width",
                    "460",
                    "--text",
                    &body,
                ])
            };
            false
        };
        if !asked {
            return;
        }
        // For how long.
        let labels: Vec<String> = list
            .durations_minutes
            .iter()
            .map(|m| text::long_duration_label(*m))
            .collect();
        let minutes = if labels.len() > 1 {
            let prompt = tr("For how long");
            let out = if tool == "kdialog" {
                let mut a: Vec<&str> = vec!["--title", &title, "--combobox", &prompt];
                a.extend(labels.iter().map(String::as_str));
                a.push("--default");
                a.push(&labels[0]);
                run(&a)
            } else {
                let mut a: Vec<&str> = vec![
                    "--list",
                    "--title",
                    &title,
                    "--text",
                    &prompt,
                    "--column",
                    &prompt,
                    "--hide-header",
                    "--width",
                    "360",
                    "--height",
                    "260",
                ];
                a.extend(labels.iter().map(String::as_str));
                run(&a)
            };
            let Ok(o) = out else { return };
            if !o.status.success() {
                return;
            }
            let chosen = String::from_utf8_lossy(&o.stdout).trim().to_string();
            match labels.iter().position(|l| *l == chosen) {
                Some(i) => Some(list.durations_minutes[i]),
                None => return,
            }
        } else {
            list.durations_minutes.first().copied()
        };
        // Why.
        let prompt = tr("Why do you need it?");
        let out = if tool == "kdialog" {
            run(&[
                "--title",
                &title,
                "--geometry",
                "460x140",
                "--inputbox",
                &prompt,
            ])
        } else {
            run(&[
                "--entry", "--title", &title, "--width", "460", "--text", &prompt,
            ])
        };
        let Ok(o) = out else { return };
        if !o.status.success() {
            return;
        }
        let reason = String::from_utf8_lossy(&o.stdout).trim().to_string();
        let _ = cmds.send(Cmd::RequestApproval {
            block_id: item.id.clone(),
            minutes,
            reason: (!reason.is_empty()).then_some(reason),
        });
    });
}

/// Ask for the device's removal from management: the admin's instructions and a reason. Runs on
/// its own thread.
fn request_removal(
    cmds: Sender<Cmd>,
    notes: tokio::sync::mpsc::UnboundedSender<Note>,
    instructions: Option<String>,
) {
    std::thread::spawn(move || {
        let title = tr("MyDM: removal from management");
        let Some(tool) = dialog_tool() else {
            let _ = notes.send((
                title,
                tr("Install zenity or kdialog to send the request from the tray."),
                true,
            ));
            return;
        };
        let prompt = text::removal_prompt(instructions.as_deref());
        let mut c = std::process::Command::new(tool);
        if !utf8_locale() {
            c.env("LC_ALL", "C.UTF-8");
        }
        if tool == "kdialog" {
            c.args([
                "--title",
                &title,
                "--geometry",
                "460x160",
                "--inputbox",
                &prompt,
            ]);
        } else {
            c.args([
                "--entry", "--title", &title, "--width", "460", "--text", &prompt,
            ]);
        }
        let Ok(o) = c.output() else { return };
        if !o.status.success() {
            return;
        }
        let reason = String::from_utf8_lossy(&o.stdout).trim().to_string();
        if reason.is_empty() {
            let _ = notes.send((title, tr("Type a reason first."), true));
            return;
        }
        let _ = cmds.send(Cmd::RequestRemoval(reason));
    });
}

fn details_text(status: Option<&Status>) -> (String, String) {
    let all = text::details(status, chrono::Utc::now());
    let mut lines = all.lines();
    let head = lines.next().unwrap_or("MyDM").to_string();
    let body: String = lines.collect::<Vec<_>>().join("\n");
    (head, body.trim().to_string())
}

fn which(prog: &str) -> bool {
    std::env::var_os("PATH")
        .is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(prog).is_file()))
}

/// kdialog on KDE, zenity elsewhere (GNOME ships it), whichever is installed.
pub(crate) fn dialog_tool() -> Option<&'static str> {
    let kde = std::env::var("XDG_CURRENT_DESKTOP")
        .unwrap_or_default()
        .to_ascii_uppercase()
        .contains("KDE");
    let order: [&'static str; 2] = if kde {
        ["kdialog", "zenity"]
    } else {
        ["zenity", "kdialog"]
    };
    order.into_iter().find(|p| which(p))
}

fn have_dialog_tool() -> bool {
    dialog_tool().is_some()
}

/// Ask for the reason in a small desktop dialog (kdialog on KDE, zenity elsewhere), then send the
/// request. Runs on its own thread: the tray's D-Bus handler must not wait.
fn request_admin(
    cmds: Sender<Cmd>,
    notes: tokio::sync::mpsc::UnboundedSender<Note>,
    minutes: u32,
    require_reason: bool,
) {
    std::thread::spawn(move || {
        let prompt = tr("Why do you need admin rights?");
        let title = tr("MyDM: request admin rights");
        // Some(Some(text)): answered; Some(None): cancelled; None: no dialog tool.
        let asked = dialog_tool().map(|tool| {
            let mut c = std::process::Command::new(tool);
            if !utf8_locale() {
                c.env("LC_ALL", "C.UTF-8");
            }
            if tool == "kdialog" {
                // Wide enough for the title and a sentence of reason.
                c.args([
                    "--title",
                    &title,
                    "--geometry",
                    "460x140",
                    "--inputbox",
                    &prompt,
                ]);
            } else {
                c.args([
                    "--entry", "--title", &title, "--width", "460", "--text", &prompt,
                ]);
            }
            match c.output() {
                Ok(o) if o.status.success() => {
                    Some(String::from_utf8_lossy(&o.stdout).trim().to_string())
                }
                _ => None,
            }
        });
        let reason = match asked {
            Some(Some(r)) if !r.is_empty() => Some(r),
            Some(None) => return,
            _ if require_reason => {
                let _ = notes.send((
                    tr("Admin rights: a reason is needed"),
                    trf(
                        "Run in a terminal: mydm-agent admin request --minutes {minutes} --reason \"…\"",
                        &[("minutes", &minutes)],
                    ),
                    true,
                ));
                return;
            }
            _ => None,
        };
        let _ = cmds.send(Cmd::AdminRequest { minutes, reason });
    });
}

/// Whether the locale in effect (LC_ALL, then LC_CTYPE, then LANG) is UTF-8.
/// Ask for what `StartupPinNeeded` lists in password dialogs (kdialog or zenity): the drive's
/// current passphrase (Linux, once) and the new PIN twice, then send them to the agent. Runs on
/// its own thread, like `request_admin`. The secrets reach the dialog tool's output only; they
/// are never on a command line.
fn set_pin(
    cmds: Sender<Cmd>,
    notes: tokio::sync::mpsc::UnboundedSender<Note>,
    need: mdm_core::local::StartupPinNeeded,
) {
    std::thread::spawn(move || {
        let (min, max) = (need.min_length, need.max_length);
        let failed = if need.pin {
            tr("Startup PIN not set")
        } else {
            tr("Disk unlock not set up")
        };
        let Some(tool) = dialog_tool() else {
            let _ = notes.send((
                failed,
                tr("Install zenity or kdialog to set the PIN from the tray."),
                true,
            ));
            return;
        };
        let title = if need.pin {
            tr("MyDM: set startup PIN")
        } else {
            tr("MyDM: set up disk unlock")
        };
        let ask = |prompt: &str| -> Option<String> {
            let mut c = std::process::Command::new(tool);
            if !utf8_locale() {
                c.env("LC_ALL", "C.UTF-8");
            }
            if tool == "kdialog" {
                c.args(["--title", &title, "--password", prompt]);
            } else {
                c.args([
                    "--entry",
                    "--hide-text",
                    "--title",
                    &title,
                    "--text",
                    prompt,
                ]);
            }
            let o = c.output().ok()?;
            o.status.success().then(|| {
                String::from_utf8_lossy(&o.stdout)
                    .trim_end_matches(['\r', '\n'])
                    .to_string()
            })
        };
        let passphrase = if need.passphrase {
            let Some(p) = ask(&tr(
                "Type the current passphrase of the encrypted drive. MyDM uses it once and doesn't keep it.",
            )) else {
                return;
            };
            Some(p)
        } else {
            None
        };
        let pin = if need.pin {
            let first = trf(
                "Choose a startup PIN of {min} to {max} digits. You will type it every time the device starts.",
                &[("min", &min), ("max", &max)],
            );
            let Some(a) = ask(&first) else { return };
            let n = a.chars().count() as u32;
            if !a.chars().all(|c| c.is_ascii_digit()) || n < min || n > max {
                let _ = notes.send((
                    failed,
                    trf(
                        "Use {min} to {max} digits, numbers only.",
                        &[("min", &min), ("max", &max)],
                    ),
                    true,
                ));
                return;
            }
            let Some(b) = ask(&tr("Type the PIN again")) else {
                return;
            };
            if a != b {
                let _ = notes.send((failed, tr("The two PINs don't match."), true));
                return;
            }
            Some(a)
        } else {
            None
        };
        let _ = cmds.send(Cmd::SetStartupPin { pin, passphrase });
    });
}

/// Ask for one hidden answer with zenity or kdialog. `None` when cancelled or there is no tool.
fn ask_secret(tool: &'static str, title: &str, prompt: &str) -> Option<String> {
    let mut c = std::process::Command::new(tool);
    if !utf8_locale() {
        c.env("LC_ALL", "C.UTF-8");
    }
    if tool == "kdialog" {
        c.args(["--title", title, "--password", prompt]);
    } else {
        c.args(["--entry", "--hide-text", "--title", title, "--text", prompt]);
    }
    let o = c.output().ok()?;
    o.status.success().then(|| {
        String::from_utf8_lossy(&o.stdout)
            .trim_end_matches(['\r', '\n'])
            .to_string()
    })
}

/// Replace the startup PIN: the drive's passphrase (which authorises it), then the new PIN twice.
fn change_pin(
    cmds: Sender<Cmd>,
    notes: tokio::sync::mpsc::UnboundedSender<Note>,
    need: mdm_core::local::StartupPinNeeded,
) {
    std::thread::spawn(move || {
        let (min, max) = (need.min_length, need.max_length);
        let failed = tr("Startup PIN not changed");
        let Some(tool) = dialog_tool() else {
            let _ = notes.send((
                failed,
                tr("Install zenity or kdialog to change the PIN from the tray."),
                true,
            ));
            return;
        };
        let title = tr("MyDM: change startup PIN");
        let passphrase = if need.passphrase {
            let Some(p) = ask_secret(
                tool,
                &title,
                &tr("Type the current passphrase of the encrypted drive. MyDM uses it once and doesn't keep it."),
            ) else {
                return;
            };
            Some(p)
        } else {
            None
        };
        let first = trf(
            "Choose a new startup PIN of {min} to {max} digits. From the next start, type the new PIN.",
            &[("min", &min), ("max", &max)],
        );
        let Some(a) = ask_secret(tool, &title, &first) else {
            return;
        };
        let n = a.chars().count() as u32;
        if !a.chars().all(|c| c.is_ascii_digit()) || n < min || n > max {
            let _ = notes.send((
                failed,
                trf(
                    "Use {min} to {max} digits, numbers only.",
                    &[("min", &min), ("max", &max)],
                ),
                true,
            ));
            return;
        }
        let Some(b) = ask_secret(tool, &title, &tr("Type the new PIN again")) else {
            return;
        };
        if a != b {
            let _ = notes.send((failed, tr("The two PINs don't match."), true));
            return;
        }
        let _ = cmds.send(Cmd::ChangeStartupPin { pin: a, passphrase });
    });
}

/// Change the password: through MyDM for an account MyDM sign-in made (current password, then
/// the new one twice), otherwise the desktop's own account settings.
fn change_password(cmds: Sender<Cmd>, notes: tokio::sync::mpsc::UnboundedSender<Note>, mydm: bool) {
    std::thread::spawn(move || {
        let failed = tr("Password not changed");
        if !mydm {
            // GNOME 46 and later, older GNOME, KDE Plasma.
            let tried: [&[&str]; 3] = [
                &["gnome-control-center", "system", "users"],
                &["gnome-control-center", "user-accounts"],
                &["systemsettings", "kcm_users"],
            ];
            for args in tried {
                if std::process::Command::new(args[0])
                    .args(&args[1..])
                    .spawn()
                    .is_ok()
                {
                    return;
                }
            }
            let _ = notes.send((
                tr("Change password"),
                tr("Open a terminal and run passwd to change your password."),
                false,
            ));
            return;
        }
        let Some(tool) = dialog_tool() else {
            let _ = notes.send((
                failed,
                tr("Install zenity or kdialog to change the password from the tray."),
                true,
            ));
            return;
        };
        let title = tr("MyDM: change password");
        let Some(current) = ask_secret(tool, &title, &tr("Type your current MyDM password."))
        else {
            return;
        };
        let Some(a) = ask_secret(
            tool,
            &title,
            &tr("Choose a new password. It works on this device and wherever you sign in with MyDM."),
        ) else {
            return;
        };
        if a.is_empty() {
            let _ = notes.send((failed, tr("Type a new password."), true));
            return;
        }
        let Some(b) = ask_secret(tool, &title, &tr("Type the new password again")) else {
            return;
        };
        if a != b {
            let _ = notes.send((failed, tr("The two passwords don't match."), true));
            return;
        }
        let _ = cmds.send(Cmd::ChangePassword { current, new: a });
    });
}

pub(crate) fn utf8_locale() -> bool {
    ["LC_ALL", "LC_CTYPE", "LANG"]
        .iter()
        .find_map(|k| std::env::var(k).ok().filter(|v| !v.is_empty()))
        .is_some_and(|v| {
            let v = v.to_ascii_lowercase();
            v.contains("utf-8") || v.contains("utf8")
        })
}

/// Show the details in a dialog; true when the user chose "Sync now".
fn details_dialog(status: Option<&Status>) -> bool {
    let Some(tool) = dialog_tool() else {
        return false;
    };
    let (head, body) = details_text(status);
    let can_sync =
        status.is_some_and(|s| s.enrolled && s.ui.show_sync_button && !text::checking(s));
    let mut c = std::process::Command::new(tool);
    // Without a UTF-8 locale (no LANG in some autostart environments) zenity refuses the
    // text's ✓ and ⚠ marks as "This option is not available".
    if !utf8_locale() {
        c.env("LC_ALL", "C.UTF-8");
    }
    let (sync_label, close_label) = (tr("Sync now"), tr("Close"));
    match tool {
        "kdialog" => {
            c.args(["--title", "MyDM"]);
            let text = format!("{head}\n\n{body}");
            if can_sync {
                c.args([
                    "--yes-label",
                    &sync_label,
                    "--no-label",
                    &close_label,
                    "--yesno",
                    &text,
                ]);
            } else {
                c.args(["--msgbox", &text]);
            }
        }
        _ => {
            // zenity's text is Pango markup.
            let esc = |s: &str| {
                s.replace('&', "&amp;")
                    .replace('<', "&lt;")
                    .replace('>', "&gt;")
            };
            let text = format!("<b>{}</b>\n\n{}", esc(&head), esc(&body));
            c.args([
                "--title",
                "MyDM",
                "--width",
                "460",
                "--icon",
                "dialog-information",
            ]);
            if can_sync {
                c.args([
                    "--question",
                    "--ok-label",
                    &sync_label,
                    "--cancel-label",
                    &close_label,
                ]);
            } else {
                c.args(["--info", "--ok-label", &close_label]);
            }
            c.args(["--text", &text]);
        }
    }
    matches!(c.status(), Ok(s) if s.success()) && can_sync
}

/// One `Entry` drawn as a ksni menu item. "Request admin rights" becomes a submenu of the
/// durations the policy allows; choosing one asks for the reason.
fn draw(e: &Entry, admin: Option<&AdminAccess>) -> MenuItem<MdmTray> {
    match e {
        Entry::Item {
            label,
            icon,
            action: Action::RequestAdmin,
            ..
        } => {
            let Some(a) = admin else {
                return MenuItem::Separator;
            };
            SubMenu {
                label: label.trim_end_matches('…').to_string(),
                icon_name: icon.to_string(),
                submenu: text::admin_durations(a)
                    .into_iter()
                    .map(|min| {
                        let need = a.require_reason;
                        StandardItem {
                            label: text::duration_choice(a, min),
                            activate: Box::new(move |t: &mut MdmTray| {
                                request_admin(t.cmds.clone(), t.notes.clone(), min, need)
                            }),
                            ..Default::default()
                        }
                        .into()
                    })
                    .collect(),
                ..Default::default()
            }
            .into()
        }
        Entry::Label(l) => StandardItem {
            label: l.clone(),
            enabled: false,
            ..Default::default()
        }
        .into(),
        Entry::Separator => MenuItem::Separator,
        Entry::Item {
            label,
            enabled,
            icon,
            action,
            ..
        } => {
            let a = action.clone();
            StandardItem {
                label: label.clone(),
                enabled: *enabled,
                icon_name: icon.to_string(),
                activate: Box::new(move |t: &mut MdmTray| t.run(&a)),
                ..Default::default()
            }
            .into()
        }
        Entry::Submenu {
            label,
            icon,
            entries,
        } => SubMenu {
            label: label.clone(),
            icon_name: icon.to_string(),
            // Labels inside a submenu stay readable (Settings lists states, not actions).
            submenu: entries
                .iter()
                .map(|e| match e {
                    Entry::Label(l) => StandardItem {
                        label: l.clone(),
                        ..Default::default()
                    }
                    .into(),
                    other => draw(other, admin),
                })
                .collect(),
            ..Default::default()
        }
        .into(),
    }
}

impl ksni::Tray for MdmTray {
    const MENU_ON_ACTIVATE: bool = true;

    fn id(&self) -> String {
        "mydm-agent".into()
    }
    fn title(&self) -> String {
        "MyDM".into()
    }
    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        let tone = text::headline(self.status.as_ref()).1;
        [22u32, 32, 48, 64]
            .into_iter()
            .map(|s| ksni::Icon {
                width: s as i32,
                height: s as i32,
                data: icon::argb(s, tone),
            })
            .collect()
    }
    fn tool_tip(&self) -> ToolTip {
        let (head, _) = text::headline(self.status.as_ref());
        ToolTip {
            title: trf("MyDM: {status}", &[("status", &head)]),
            description: self
                .status
                .as_ref()
                .filter(|s| s.enrolled)
                .map(|s| text::sync_line(s, chrono::Utc::now()))
                .unwrap_or_default(),
            ..Default::default()
        }
    }
    fn menu(&self) -> Vec<MenuItem<Self>> {
        menu::build_with(
            self.status.as_ref(),
            self.admin.as_ref(),
            crate::sso::status().as_ref(),
            chrono::Utc::now(),
        )
        .iter()
        .map(|e| draw(e, self.admin.as_ref()))
        .collect()
    }
    fn watcher_online(&self) {
        self.host.store(true, Ordering::SeqCst);
    }
    fn watcher_offline(&self, _reason: OfflineReason) -> bool {
        // Keep running: the host may start later (sign-in) or come back (shell restart).
        self.host.store(false, Ordering::SeqCst);
        true
    }
}

/// `mydm-tray --details` while a tray already runs (the applications menu entry): the
/// desktop's own app, else the dialog only.
fn details_once() -> Result<()> {
    if crate::native::open(&["--info", "status"]).is_ok() {
        return Ok(());
    }
    let status = mdm_ui_core::Client::connect()
        .and_then(|mut c| c.status())
        .ok();
    if details_dialog(status.as_ref()) {
        if let Ok(mut c) = mdm_ui_core::Client::connect() {
            let _ = c.sync_now();
        }
    } else if !have_dialog_tool() {
        print!("{}", text::details(status.as_ref(), chrono::Utc::now()));
    }
    Ok(())
}

fn on_gnome() -> bool {
    std::env::var("XDG_CURRENT_DESKTOP")
        .unwrap_or_default()
        .to_ascii_uppercase()
        .contains("GNOME")
}

pub fn run(opts: Options) -> Result<()> {
    // One tray per user session.
    // Per user: the session's runtime directory, else the user's cache directory; never a shared
    // directory like /tmp, where another user could plant the file or a symlink.
    let dir = match std::env::var_os("XDG_RUNTIME_DIR") {
        Some(d) => std::path::PathBuf::from(d),
        None => {
            let home =
                std::env::var_os("HOME").context("neither XDG_RUNTIME_DIR nor HOME is set")?;
            let d = std::path::PathBuf::from(home).join(".cache");
            std::fs::create_dir_all(&d)?;
            d
        }
    };
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("mdm-tray.lock"))
        .context("opening the tray's lock file")?;
    if lock.try_lock().is_err() {
        // A tray already runs in this session: the menu entry still opens the details.
        return if opts.details { details_once() } else { Ok(()) };
    }
    crate::hidden::clear();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    rt.block_on(async move {
        let (cmd_tx, cmd_rx) = std::sync::mpsc::channel();
        let cmd_tx_dialog = cmd_tx.clone();
        let (note_tx, mut note_rx) = tokio::sync::mpsc::unbounded_channel::<Note>();
        let (ev_tx, mut ev_rx) = tokio::sync::mpsc::unbounded_channel();
        let host = Arc::new(AtomicBool::new(false));
        let tray = MdmTray {
            status: None,
            admin: None,
            cmds: cmd_tx,
            notes: note_tx.clone(),
            host: host.clone(),
        };
        // The service is asked first: messages from IT and notices don't wait for the icon, whose
        // registration on the session bus can take a while where no tray host answers.
        let poller = std::thread::spawn(move || {
            poll::run(cmd_rx, move |e| {
                let _ = ev_tx.send(e);
            })
        });
        // Spawn even when no tray host is up yet; the item registers when one appears.
        let handle = tray
            .assume_sni_available(true)
            .spawn()
            .await
            .map_err(|e| anyhow::anyhow!("can't start the tray item on the session bus: {e}"))?;
        // Notifications on the session bus; without a notification service they're skipped.
        let bus = zbus::Connection::session().await.ok();
        let mut installs = Installs::default();
        let mut asked = Asked::default();
        // Buttons pressed on notifications, and notifications closed.
        let mut signals = match bus.as_ref() {
            Some(b) => note_signals(b).await,
            None => None,
        };
        // The time left on a countdown.
        let mut minute = tokio::time::interval(Duration::from_secs(60));
        minute.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Whether the panel still knows the icon.
        let mut icon_check = tokio::time::interval(ICON_CHECK);
        icon_check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut registration = Registration::default();
        let mut first = true;
        let mut details = opts.details || opts.show_menu;
        let no_host_check = tokio::time::sleep(NO_HOST_AFTER);
        tokio::pin!(no_host_check);
        let mut told = false;
        // The helpdesk the policy names, for the "From …" line of messages from IT.
        let mut helpdesk: Option<String> = None;
        // The notification of the check that the person started.
        let mut check_note = 0u32;
        loop {
            tokio::select! {
                e = ev_rx.recv() => match e {
                    Some(Event::Status(s)) => {
                        helpdesk = s
                            .as_ref()
                            .and_then(|s| s.helpdesk.as_ref())
                            .and_then(|h| h.name.clone());
                        if let Some(bus) = bus.as_ref() {
                            installs.update(bus, s.as_deref()).await;
                        }
                        handle.update(|t| t.status = s.map(|b| *b)).await;
                        if first {
                            first = false;
                            if std::mem::take(&mut details) {
                                handle.update(|t| t.show_info("status")).await;
                            }
                        }
                    }
                    // Windows only: Linux commands run in the agent.
                    Some(Event::Launch(_)) => {}
                    Some(Event::Admin(a)) => {
                        handle.update(|t| t.admin = a.map(|b| *b)).await;
                    }
                    Some(Event::Notify { title, body, warning }) => {
                        let _ = note_tx.send((title, body, warning));
                    }
                    Some(Event::Check(l)) => {
                        if let Some(bus) = bus.as_ref() {
                            check_note = check_notify(bus, &l, check_note).await;
                        }
                    }
                    Some(Event::Message { id: _, title, body }) => {
                        let from = mdm_ui_core::text::message_from(helpdesk.as_deref());
                        let shown = match bus.as_ref() {
                            Some(bus) => message_note(bus, &title, &body, &from).await,
                            None => false,
                        };
                        // No notification service: a plain window is still better than nothing.
                        if !shown {
                            std::thread::spawn(move || {
                                message_window(&title, &format!("{body}\n\n{from}"))
                            });
                        }
                    }
                    Some(Event::Prompt(p)) => {
                        if let Some(bus) = bus.as_ref() {
                            asked.show(bus, *p).await;
                            minute.reset();
                        }
                    }
                    Some(Event::PromptGone) => {
                        if let Some(bus) = bus.as_ref() {
                            asked.close(bus).await;
                        }
                    }
                    Some(Event::PromptOthers(id)) => {
                        let on_note = match bus.as_ref() {
                            Some(bus) => asked.ask_others(bus, &id).await,
                            None => false,
                        };
                        if !on_note {
                            others_window(cmd_tx_dialog.clone(), id);
                        }
                    }
                    Some(Event::BlockDialog(item, list)) => {
                        let (cmds, notes) = (cmd_tx_dialog.clone(), note_tx.clone());
                        block_dialog(cmds, notes, *item, *list);
                    }
                    None => break, // the poller stopped (Quit)
                },
                n = note_rx.recv() => {
                    if let (Some((title, body, warning)), Some(bus)) = (n, bus.as_ref()) {
                        notify(bus, &title, &body, warning).await;
                    }
                }
                Some(s) = next_signal(&mut signals) => {
                    if let Some(answer) = asked.signal(s) {
                        let _ = cmd_tx_dialog.send(answer);
                    }
                }
                _ = minute.tick(), if asked.counting() => {
                    if let Some(bus) = bus.as_ref() {
                        asked.again(bus).await;
                    }
                }
                _ = icon_check.tick() => {
                    if let Some(bus) = bus.as_ref() {
                        registration.check(bus).await;
                    }
                }
                _ = &mut no_host_check, if !told => {
                    told = true;
                    // ksni only says when a watcher appears later, not one already there.
                    let watcher = match bus.as_ref() {
                        Some(b) => has_name(b, "org.kde.StatusNotifierWatcher").await,
                        None => false,
                    };
                    if !host.load(Ordering::SeqCst) && !watcher {
                        let body = if on_gnome() {
                            tr("Turn on the AppIndicator extension (Extensions app) to see the MyDM icon in the top bar. Until then, open MyDM from the applications menu.")
                        } else {
                            tr("This desktop has no tray area for the MyDM icon. Open MyDM from the applications menu instead.")
                        };
                        let _ = note_tx.send((tr("MyDM is running"), body, false));
                    }
                }
            }
        }
        handle.shutdown().await;
        let _ = poller.join();
        Ok(())
    })
}

/// App store installs with progress (PLAN.md, "Progress and notifications on devices"). On KDE
/// Plasma each install is a job in the tray's own progress view (KDE's job view service,
/// `org.kde.JobViewServer`); elsewhere a notification updated in place, with the bar as the
/// `value` hint where the notification server draws one (not GNOME) and the percent in the text.
#[derive(Default)]
struct Installs {
    tracker: crate::progress::Tracker,
    /// App id → KDE job view.
    jobs: HashMap<String, zbus::zvariant::OwnedObjectPath>,
    /// App id → notification id to replace.
    notes: HashMap<String, u32>,
    /// Whether to send the `value` hint (asked once): Xfce's notifyd draws a bar for it but then
    /// drops the text, so there the percent goes in the text only.
    bar_hint: Option<bool>,
}

const JOB_SERVICE: &str = "org.kde.kuiserver";
const JOB_VIEW: &str = "org.kde.JobViewV2";

impl Installs {
    async fn update(&mut self, bus: &zbus::Connection, s: Option<&Status>) {
        for (id, shown) in self.tracker.changes(s, &text::format_size) {
            match shown {
                Some(sh) => self.show(bus, &id, &sh).await,
                None => self.end(bus, &id).await,
            }
        }
    }

    async fn show(&mut self, bus: &zbus::Connection, id: &str, sh: &crate::progress::Shown) {
        if !self.jobs.contains_key(id)
            && !self.notes.contains_key(id)
            && has_name(bus, JOB_SERVICE).await
        {
            if let Ok(r) = bus
                .call_method(
                    Some(JOB_SERVICE),
                    "/JobViewServer",
                    Some("org.kde.JobViewServer"),
                    "requestView",
                    &("MyDM", "system-software-install", 0i32), // product name
                )
                .await
            {
                if let Ok(path) = r.body().deserialize::<zbus::zvariant::OwnedObjectPath>() {
                    self.jobs.insert(id.to_string(), path);
                }
            }
        }
        if let Some(path) = self.jobs.get(id) {
            let _ = bus
                .call_method(
                    Some(JOB_SERVICE),
                    path.as_str(),
                    Some(JOB_VIEW),
                    "setInfoMessage",
                    &(sh.title.as_str(),),
                )
                .await;
            let _ = bus
                .call_method(
                    Some(JOB_SERVICE),
                    path.as_str(),
                    Some(JOB_VIEW),
                    "setDescriptionField",
                    &(0u32, tr("Status"), sh.line.as_str()),
                )
                .await;
            if let Some(p) = sh.percent {
                let _ = bus
                    .call_method(
                        Some(JOB_SERVICE),
                        path.as_str(),
                        Some(JOB_VIEW),
                        "setPercent",
                        &(u32::from(p),),
                    )
                    .await;
            }
            return;
        }
        let body = match sh.percent {
            Some(p) => format!("{} ({p} %)", sh.line),
            None => sh.line.clone(),
        };
        let mut hints: HashMap<&str, zbus::zvariant::Value> = HashMap::new();
        hints.insert("desktop-entry", zbus::zvariant::Value::from("mydm-tray"));
        hints.insert("category", zbus::zvariant::Value::from("transfer"));
        hints.insert("suppress-sound", zbus::zvariant::Value::Bool(true));
        // Normal the first time (GNOME shows a banner), low for updates (no banner each second).
        let replaces = self.notes.get(id).copied().unwrap_or(0);
        hints.insert(
            "urgency",
            zbus::zvariant::Value::U8(if replaces == 0 { 1 } else { 0 }),
        );
        if self.bar_hint.is_none() {
            self.bar_hint = Some(!server_name(bus).await.to_ascii_lowercase().contains("xfce"));
        }
        if let (Some(p), Some(true)) = (sh.percent, self.bar_hint) {
            hints.insert("value", zbus::zvariant::Value::I32(i32::from(p)));
        }
        let actions: Vec<&str> = vec![];
        if let Ok(r) = bus
            .call_method(
                Some("org.freedesktop.Notifications"),
                "/org/freedesktop/Notifications",
                Some("org.freedesktop.Notifications"),
                "Notify",
                &(
                    "MyDM", // product name
                    replaces,
                    "system-software-install",
                    sh.title.as_str(),
                    body.as_str(),
                    actions,
                    hints,
                    0i32, // stays until the install ends
                ),
            )
            .await
        {
            if let Ok(n) = r.body().deserialize::<u32>() {
                self.notes.insert(id.to_string(), n);
            }
        }
    }

    async fn end(&mut self, bus: &zbus::Connection, id: &str) {
        if let Some(path) = self.jobs.remove(id) {
            let _ = bus
                .call_method(
                    Some(JOB_SERVICE),
                    path.as_str(),
                    Some(JOB_VIEW),
                    "terminate",
                    &("",),
                )
                .await;
        }
        if let Some(n) = self.notes.remove(id) {
            let _ = bus
                .call_method(
                    Some("org.freedesktop.Notifications"),
                    "/org/freedesktop/Notifications",
                    Some("org.freedesktop.Notifications"),
                    "CloseNotification",
                    &(n,),
                )
                .await;
        }
    }
}

/// What a notification server said about one of its notifications (by its id).
enum NoteSignal {
    Pressed(u32, String),
    Closed(u32),
}

/// The notification server's signals; `zbus` takes them only from the owner of its bus name, so
/// another program can't press a button.
async fn note_signals(bus: &zbus::Connection) -> Option<zbus::proxy::SignalStream<'static>> {
    let p = zbus::Proxy::new(
        bus,
        "org.freedesktop.Notifications",
        "/org/freedesktop/Notifications",
        "org.freedesktop.Notifications",
    )
    .await
    .ok()?;
    p.receive_all_signals().await.ok()
}

/// The next button or closing; waits for ever where there are no signals.
async fn next_signal(
    signals: &mut Option<zbus::proxy::SignalStream<'static>>,
) -> Option<NoteSignal> {
    let Some(s) = signals.as_mut() else {
        return std::future::pending().await;
    };
    while let Some(m) = s.next().await {
        let member = m.header().member().map(|n| n.to_string());
        match member.as_deref() {
            Some("ActionInvoked") => {
                if let Ok((id, key)) = m.body().deserialize::<(u32, String)>() {
                    return Some(NoteSignal::Pressed(id, key));
                }
            }
            Some("NotificationClosed") => {
                if let Ok((id, _)) = m.body().deserialize::<(u32, u32)>() {
                    return Some(NoteSignal::Closed(id));
                }
            }
            _ => {}
        }
    }
    // The bus is gone: nothing comes any more.
    *signals = None;
    None
}

/// The question before updates and restarts (contract §56.6) as a notification with buttons, and
/// the second one before a restart that ends somebody else's session.
#[derive(Default)]
struct Asked {
    /// What is on screen, and its notification.
    shown: Option<(UpdatePrompt, u32)>,
    /// The question's id, and the notification that asks about the others.
    others: Option<(String, u32)>,
}

impl Asked {
    async fn show(&mut self, bus: &zbus::Connection, p: UpdatePrompt) {
        let now = chrono::Utc::now();
        let v = prompt::view(&p, now);
        let mut body = v.body;
        if let Some(l) = prompt::time_left(&p, now) {
            body.push('\n');
            body.push_str(&l);
        }
        let mut actions = vec![];
        if let Some(l) = v.now {
            actions.push(("now".to_string(), l));
        }
        actions.extend(
            v.later
                .into_iter()
                .map(|(kind, l)| (format!("later:{kind}"), l)),
        );
        let replaces = self.shown.as_ref().map_or(0, |s| s.1);
        let id = question(bus, replaces, &v.title, &body, &actions, v.countdown).await;
        self.shown = id.map(|id| (p, id));
    }

    /// The countdown again with the time left now, in place.
    async fn again(&mut self, bus: &zbus::Connection) {
        if let Some(p) = self.shown.as_ref().map(|s| s.0.clone()) {
            self.show(bus, p).await;
        }
    }

    fn counting(&self) -> bool {
        self.shown
            .as_ref()
            .is_some_and(|s| s.0.countdown_until.is_some())
    }

    async fn close(&mut self, bus: &zbus::Connection) {
        for id in [
            self.shown.take().map(|s| s.1),
            self.others.take().map(|o| o.1),
        ]
        .into_iter()
        .flatten()
        {
            close_note(bus, id).await;
        }
    }

    /// False when the server shows no buttons: the caller asks in a window.
    async fn ask_others(&mut self, bus: &zbus::Connection, id: &str) -> bool {
        if !capabilities(bus).await.iter().any(|c| c == "actions") {
            return false;
        }
        let (title, body) = prompt::others_question();
        let actions = [
            ("now".to_string(), tr("Restart now")),
            ("cancel".to_string(), tr("Cancel")),
        ];
        let note = question(bus, 0, &title, &body, &actions, true).await;
        self.others = note.map(|n| (id.to_string(), n));
        note.is_some()
    }

    /// What the person answered, if this was one of the two questions. Closing one is no answer,
    /// and a closed countdown isn't put back every minute.
    fn signal(&mut self, s: NoteSignal) -> Option<Cmd> {
        let (note, key) = match s {
            NoteSignal::Pressed(id, key) => (id, Some(key)),
            NoteSignal::Closed(id) => (id, None),
        };
        if self.others.as_ref().is_some_and(|o| o.1 == note) {
            let (id, _) = self.others.take()?;
            return (key.as_deref() == Some("now")).then_some(Cmd::AnswerPrompt {
                id,
                later: None,
                others_ok: true,
            });
        }
        if self.shown.as_ref().is_none_or(|s| s.1 != note) {
            return None;
        }
        let (p, _) = self.shown.take()?;
        let later = match key.as_deref()? {
            "now" => None,
            k => Some(k.strip_prefix("later:")?.to_string()),
        };
        Some(Cmd::AnswerPrompt {
            id: p.id,
            later,
            others_ok: false,
        })
    }
}

/// A notification that asks something and stays until it is answered or closed; a server without
/// buttons gets the way to the menu instead. `last`: critical, shown over everything.
async fn question(
    bus: &zbus::Connection,
    replaces: u32,
    title: &str,
    body: &str,
    actions: &[(String, String)],
    last: bool,
) -> Option<u32> {
    let can = capabilities(bus).await;
    let buttons = can.iter().any(|c| c == "actions");
    let mut body = body.to_string();
    if !buttons && !actions.is_empty() {
        body.push('\n');
        body.push_str(&tr("Open the MyDM menu to answer."));
    }
    if can.iter().any(|c| c == "body-markup") {
        body = body
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;");
    }
    let keys: Vec<&str> = if buttons {
        actions
            .iter()
            .flat_map(|(k, l)| [k.as_str(), l.as_str()])
            .collect()
    } else {
        vec![]
    };
    let mut hints: HashMap<&str, zbus::zvariant::Value> = HashMap::new();
    hints.insert(
        "urgency",
        zbus::zvariant::Value::U8(if last { 2 } else { 1 }),
    );
    hints.insert("category", zbus::zvariant::Value::from("x-mydm.question"));
    hints.insert("desktop-entry", zbus::zvariant::Value::from("mydm-tray"));
    bus.call_method(
        Some("org.freedesktop.Notifications"),
        "/org/freedesktop/Notifications",
        Some("org.freedesktop.Notifications"),
        "Notify",
        &(
            "MyDM", // product name
            replaces,
            "system-software-update",
            title,
            body.as_str(),
            keys,
            hints,
            0i32, // never expires
        ),
    )
    .await
    .ok()?
    .body()
    .deserialize::<u32>()
    .ok()
}

async fn close_note(bus: &zbus::Connection, id: u32) {
    let _ = bus
        .call_method(
            Some("org.freedesktop.Notifications"),
            "/org/freedesktop/Notifications",
            Some("org.freedesktop.Notifications"),
            "CloseNotification",
            &(id,),
        )
        .await;
}

/// The question about others who are signed in, without notification buttons: kdialog or zenity,
/// with **Cancel** for everything but a clear yes. Runs on its own thread.
fn others_window(cmds: Sender<Cmd>, id: String) {
    std::thread::spawn(move || {
        let (title, body) = prompt::others_question();
        let (yes, no) = (tr("Restart now"), tr("Cancel"));
        let Some(tool) = dialog_tool() else { return };
        let mut c = std::process::Command::new(tool);
        if !utf8_locale() {
            c.env("LC_ALL", "C.UTF-8");
        }
        if tool == "kdialog" {
            c.args(["--title", &title, "--yes-label", &yes, "--no-label", &no]);
            c.args(["--warningyesno", &body]);
        } else {
            c.args(["--question", "--no-markup", "--default-cancel"]);
            c.args(["--title", &title, "--width", "460", "--text", &body]);
            c.args(["--ok-label", &yes, "--cancel-label", &no]);
        }
        if c.status().is_ok_and(|s| s.success()) {
            let _ = cmds.send(Cmd::AnswerPrompt {
                id,
                later: None,
                others_ok: true,
            });
        }
    });
}

/// A message from IT (contract §60): critical, so GNOME and Plasma keep it on screen until it is
/// closed, resident, with an OK button. The body is escaped where the server reads markup, so
/// nothing in a message becomes markup or a link. False when no notification server took it.
async fn message_note(bus: &zbus::Connection, title: &str, body: &str, from: &str) -> bool {
    let markup = capabilities(bus).await.iter().any(|c| c == "body-markup");
    let body = if markup {
        let esc = |s: &str| {
            s.replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
        };
        format!("{}\n\n<i>{}</i>", esc(body), esc(from))
    } else {
        format!("{body}\n\n{from}")
    };
    let mut hints: HashMap<&str, zbus::zvariant::Value> = HashMap::new();
    hints.insert("urgency", zbus::zvariant::Value::U8(2));
    hints.insert("resident", zbus::zvariant::Value::Bool(true));
    hints.insert("category", zbus::zvariant::Value::from("x-mydm.message"));
    hints.insert("desktop-entry", zbus::zvariant::Value::from("mydm-tray"));
    let ok = tr("OK");
    let actions: Vec<&str> = vec!["default", ok.as_str()];
    bus.call_method(
        Some("org.freedesktop.Notifications"),
        "/org/freedesktop/Notifications",
        Some("org.freedesktop.Notifications"),
        "Notify",
        &(
            "MyDM", // product name
            0u32,
            "dialog-information",
            title,
            body.as_str(),
            actions,
            hints,
            0i32, // never expires
        ),
    )
    .await
    .is_ok()
}

/// What the notification server can do (`body-markup`, `actions`, …).
async fn capabilities(bus: &zbus::Connection) -> Vec<String> {
    let Ok(r) = bus
        .call_method(
            Some("org.freedesktop.Notifications"),
            "/org/freedesktop/Notifications",
            Some("org.freedesktop.Notifications"),
            "GetCapabilities",
            &(),
        )
        .await
    else {
        return vec![];
    };
    r.body().deserialize::<Vec<String>>().unwrap_or_default()
}

/// Say why the store didn't open, in a window: the person just clicked and waits for one.
pub(crate) fn store_needs_browser() {
    message_window(
        &tr("App Store"),
        &tr("The App Store needs a web browser. Install one, or ask your IT department."),
    );
}

/// Without a notification service: kdialog or zenity, when one is installed.
fn message_window(title: &str, text: &str) {
    for tool in ["kdialog", "zenity"] {
        let mut c = std::process::Command::new(tool);
        if tool == "kdialog" {
            c.args(["--title", title, "--msgbox", text]);
        } else {
            c.args([
                "--info",
                "--no-markup",
                "--title",
                title,
                "--width",
                "460",
                "--text",
                text,
            ]);
        }
        if c.status().is_ok() {
            return;
        }
    }
}

/// The notification server's name ("gnome-shell", "Plasma", "Xfce Notify Daemon"…).
async fn server_name(bus: &zbus::Connection) -> String {
    let Ok(r) = bus
        .call_method(
            Some("org.freedesktop.Notifications"),
            "/org/freedesktop/Notifications",
            Some("org.freedesktop.Notifications"),
            "GetServerInformation",
            &(),
        )
        .await
    else {
        return String::new();
    };
    r.body()
        .deserialize::<(String, String, String, String)>()
        .map(|i| i.0)
        .unwrap_or_default()
}

/// Someone owns this name on the session bus (KDE's job view service, a tray host).
/// Keeps the icon with the tray host. `ksni` registers it when a host appears, once; a panel that
/// is still starting after a crash can miss or refuse that, or lose its list. Then this registers
/// it again, a few times for each host: one that doesn't list what it was given is left alone.
#[derive(Default)]
struct Registration {
    /// The bus connection that holds the watcher's name, and the tries with it.
    host: Option<String>,
    tries: u32,
}

const REGISTER_TRIES: u32 = 3;

impl Registration {
    /// Whether to register now, given who the host is and whether it lists the icon.
    fn due(&mut self, host: Option<String>, listed: bool) -> bool {
        if self.host != host {
            // Leave `ksni` the first look at a new host.
            self.host = host;
            self.tries = 0;
            return false;
        }
        if self.host.is_none() {
            return false;
        }
        if listed {
            self.tries = 0;
            return false;
        }
        self.tries += 1;
        self.tries <= REGISTER_TRIES
    }

    async fn check(&mut self, bus: &zbus::Connection) {
        // The name `ksni` takes for a program's first (here: only) icon.
        let item = format!("org.kde.StatusNotifierItem-{}-1", std::process::id());
        let host = owner_of(bus, WATCHER).await;
        // Hosts list the item under its name or under its connection.
        let listed = match (&host, owner_of(bus, &item).await) {
            (Some(_), Some(conn)) => match listed_items(bus).await {
                Some(l) => is_listed(&l, &item, &conn),
                None => true, // can't be asked: nothing to go by
            },
            _ => true,
        };
        if self.due(host, listed) {
            let r = bus
                .call_method(
                    Some(WATCHER),
                    "/StatusNotifierWatcher",
                    Some(WATCHER),
                    "RegisterStatusNotifierItem",
                    &(item.as_str(),),
                )
                .await;
            match r {
                Ok(_) => eprintln!("mydm-tray: the panel had lost the icon; put back"),
                Err(e) => eprintln!("mydm-tray: putting the icon back: {e}"),
            }
        }
    }
}

/// `items` are bus names, with the item's path behind them on most hosts.
fn is_listed(items: &[String], name: &str, conn: &str) -> bool {
    items.iter().any(|i| {
        [name, conn].iter().any(|n| {
            i.strip_prefix(n)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with(['/', '@']))
        })
    })
}

async fn listed_items(bus: &zbus::Connection) -> Option<Vec<String>> {
    let r = bus
        .call_method(
            Some(WATCHER),
            "/StatusNotifierWatcher",
            Some("org.freedesktop.DBus.Properties"),
            "Get",
            &(WATCHER, "RegisteredStatusNotifierItems"),
        )
        .await
        .ok()?;
    let v: zbus::zvariant::OwnedValue = r.body().deserialize().ok()?;
    v.try_into().ok()
}

/// The unique name of the connection that owns `name`.
async fn owner_of(bus: &zbus::Connection, name: &str) -> Option<String> {
    let r = bus
        .call_method(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            Some("org.freedesktop.DBus"),
            "GetNameOwner",
            &(name,),
        )
        .await
        .ok()?;
    r.body().deserialize::<String>().ok()
}

async fn has_name(bus: &zbus::Connection, name: &str) -> bool {
    let Ok(r) = bus
        .call_method(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            Some("org.freedesktop.DBus"),
            "NameHasOwner",
            &(name,),
        )
        .await
    else {
        return false;
    };
    r.body().deserialize::<bool>().unwrap_or(false)
}

/// How the check goes that the person started from the menu: one notification, replaced in place
/// (`note`: its id, 0 for a new one). Returns the id to replace next, 0 once the check is over.
async fn check_notify(bus: &zbus::Connection, l: &mdm_ui_core::refresh::Look, note: u32) -> u32 {
    let mut hints: HashMap<&str, zbus::zvariant::Value> = HashMap::new();
    hints.insert("desktop-entry", zbus::zvariant::Value::from("mydm-tray"));
    hints.insert("suppress-sound", zbus::zvariant::Value::Bool(true));
    // Normal for the first and the result (GNOME shows a banner), low for the steps between.
    let quiet = l.busy() && note != 0;
    hints.insert("urgency", zbus::zvariant::Value::U8(u8::from(!quiet)));
    let icon = if l.bad() {
        "dialog-warning"
    } else {
        "view-refresh"
    };
    let actions: Vec<&str> = vec![];
    // Stays while the check runs, then as long as the desktop shows any.
    let time = if l.busy() { 0i32 } else { -1 };
    let r = bus
        .call_method(
            Some("org.freedesktop.Notifications"),
            "/org/freedesktop/Notifications",
            Some("org.freedesktop.Notifications"),
            "Notify",
            &(
                "MyDM", // product name
                note,
                icon,
                l.title.as_str(),
                l.body(),
                actions,
                hints,
                time,
            ),
        )
        .await;
    match r.map(|r| r.body().deserialize::<u32>()) {
        Ok(Ok(id)) if l.busy() => id,
        _ => 0,
    }
}

async fn notify(bus: &zbus::Connection, title: &str, body: &str, warning: bool) {
    let mut hints: HashMap<&str, zbus::zvariant::Value> = HashMap::new();
    hints.insert(
        "urgency",
        zbus::zvariant::Value::U8(if warning { 2 } else { 1 }),
    );
    hints.insert("desktop-entry", zbus::zvariant::Value::from("mydm-tray"));
    let actions: Vec<&str> = vec![];
    let icon = if warning {
        "dialog-warning"
    } else {
        "dialog-information"
    };
    let _ = bus
        .call_method(
            Some("org.freedesktop.Notifications"),
            "/org/freedesktop/Notifications",
            Some("org.freedesktop.Notifications"),
            "Notify",
            &("MyDM", 0u32, icon, title, body, actions, hints, -1i32),
        )
        .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_icon_is_registered_again_where_the_panel_lost_it() {
        let host = |n: &str| Some(n.to_string());
        let mut r = Registration::default();
        // A host appears: ksni registers with it first.
        assert!(!r.due(host(":1.5"), false));
        assert!(r.due(host(":1.5"), false));
        assert!(!r.due(host(":1.5"), true));
        // Lost again; a host that never lists it is asked three times only.
        let tries = (0..10).filter(|_| r.due(host(":1.5"), false)).count();
        assert_eq!(tries, REGISTER_TRIES as usize);
        // The panel crashed and came back.
        assert!(!r.due(None, true));
        assert!(!r.due(host(":1.9"), false));
        assert!(r.due(host(":1.9"), false));
    }

    #[test]
    fn hosts_name_the_icon_in_different_ways() {
        let (name, conn) = ("org.kde.StatusNotifierItem-42-1", ":1.7");
        for listed in [
            "org.kde.StatusNotifierItem-42-1",
            "org.kde.StatusNotifierItem-42-1/StatusNotifierItem",
            ":1.7/StatusNotifierItem",
            ":1.7@/StatusNotifierItem",
        ] {
            assert!(is_listed(&[listed.to_string()], name, conn), "{listed}");
        }
        for other in [
            "org.kde.StatusNotifierItem-42-12",
            ":1.77/StatusNotifierItem",
        ] {
            assert!(!is_listed(&[other.to_string()], name, conn), "{other}");
        }
    }

    fn asked() -> Asked {
        Asked {
            shown: Some((
                UpdatePrompt {
                    id: "a".into(),
                    ..Default::default()
                },
                7,
            )),
            others: None,
        }
    }

    #[test]
    fn buttons_answer_their_own_question() {
        let mut a = asked();
        let later = NoteSignal::Pressed(7, "later:one_hour".into());
        assert!(matches!(
            a.signal(later),
            Some(Cmd::AnswerPrompt { id, later: Some(l), others_ok: false })
                if id == "a" && l == "one_hour"
        ));
        assert!(a.shown.is_none());
        let mut a = asked();
        assert!(a.signal(NoteSignal::Pressed(8, "now".into())).is_none());
        assert!(a.shown.is_some(), "another program's notification");
        assert!(a.signal(NoteSignal::Closed(7)).is_none());
        assert!(a.shown.is_none(), "closing is no answer");
    }

    #[test]
    fn others_need_a_second_yes() {
        let mut a = asked();
        a.others = Some(("a".into(), 9));
        assert!(a.signal(NoteSignal::Pressed(9, "cancel".into())).is_none());
        a.others = Some(("a".into(), 9));
        assert!(matches!(
            a.signal(NoteSignal::Pressed(9, "now".into())),
            Some(Cmd::AnswerPrompt {
                others_ok: true,
                ..
            })
        ));
    }
}
