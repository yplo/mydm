// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The tray menu as data, built once here so every desktop shows the same entries in the same order:
//! Windows (notification area), KDE Plasma, GNOME (AppIndicator), Xfce and the others that host a
//! StatusNotifierItem. Each front end only draws it (PLAN.md, "Optional settings view and app store
//! (Windows and Linux)": tray icon with menu).

use crate::i18n::{self, tr, trf};
use crate::text;
use chrono::{DateTime, Utc};
use mdm_core::admin_access::GrantState;
use mdm_core::device_sso::{SessionState, TrayStatus};
use mdm_core::local::{AdminAccess, Status, UpdatePrompt};
use mdm_core::removal::{RemovalStatus, RequestState};

/// What choosing an entry does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    SyncNow,
    /// Open the device status view (the information window's Status tab).
    Details,
    /// Open the information window's About tab (version, copyright, licence, link).
    About,
    /// Open the full-screen app store (WinUI 3 app on Windows 10 1809 and later, otherwise the
    /// web store the tray serves). The menu never lists apps: a store may offer thousands.
    OpenStore,
    /// Hide the tray until the next sign-in.
    Hide,
    /// Open a helpdesk link: `mailto:<address>` or an `https://` website (checked again before
    /// it is handed to the desktop, see `safe_link`).
    Open(String),
    /// Ask for temporary admin rights: each front end asks for the duration and the reason
    /// (Windows: one dialog; Linux: a duration submenu, then a reason dialog).
    RequestAdmin,
    /// Give admin rights back now, or withdraw a request that is still waiting.
    EndAdmin,
    /// Choose the startup PIN the policy asks for (`Status::startup_pin`): each front end asks
    /// for it twice in a dialog and sends it to the agent service.
    SetStartupPin,
    /// Replace the startup PIN that is set (`Status::startup_pin_change`): each front end asks
    /// for the new PIN twice (and on Linux the drive's passphrase).
    ChangeStartupPin,
    /// Change the user's password: through MyDM where `Status::password_change` names their
    /// MyDM account (current password, new one twice), otherwise the OS's own settings open.
    ChangePassword,
    /// Show the apps in this language from now on (`None`: follow the system); saved per user
    /// (`i18n::choose`). Added with the Language menu; front ends redraw after it.
    SetLanguage(Option<&'static str>),
    /// A blocked app (its block id): front ends show what happened and offer Request approval.
    BlockedApp(String),
    /// Second factors at the sign-in (contract §35.7): list, add (password, QR code, a code),
    /// remove (password). Shown while `Status::signin_factors`.
    SigninSecurity,
    /// The person's own page with their work apps (checked like `Open`).
    OpenApps(String),
    /// Sign in to work apps again, or sign out of them (contract §41).
    SsoSignin,
    SsoSignout,
    /// **Troubleshoot connection…**: the network troubleshooter with its recovery steps (shown
    /// while `Status::network_check` says the agent has it).
    TroubleshootConnection,
    /// Ask for the device's removal from management: each front end asks for the reason.
    RequestRemoval,
    /// Take the waiting request back.
    WithdrawRemoval,
    /// Windows: open this uninstaller or removal tool, with its parameters, with Windows'
    /// administrator prompt (`Status::removal_tools`).
    OpenRemovalTool(Vec<String>),
    /// The answer to `Status::prompt` (its `id`): go ahead, or `later` (the kind of one of its
    /// choices; contract §56.6).
    AnswerPrompt {
        id: String,
        later: Option<String>,
    },
}

/// A themed icon name (freedesktop names, for Linux menus).
pub type IconName = &'static str;

/// The MyDM icon (`mdm_core::store_icons` kind) drawn beside an entry in menus that show our own
/// pictures (the Windows tray, owner 5 Dec 2026), in the device's icon set. `None`: no picture.
pub fn picture(e: &Entry) -> Option<&'static str> {
    match e {
        Entry::Item { action, .. } => match action {
            Action::SyncNow => Some("update"),
            Action::Details | Action::About => Some("info"),
            Action::OpenStore => Some("store"),
            Action::Open(link) if link.starts_with("mailto:") => Some("mail"),
            Action::Open(_) => Some("support"),
            Action::RequestAdmin => Some("elevate"),
            Action::EndAdmin => Some("permission"),
            Action::RequestRemoval | Action::WithdrawRemoval => Some("request"),
            Action::SetStartupPin | Action::ChangeStartupPin | Action::ChangePassword => {
                Some("password")
            }
            Action::SigninSecurity | Action::SsoSignin | Action::SsoSignout => Some("permission"),
            Action::OpenApps(_) => Some("store"),
            Action::TroubleshootConnection => Some("support"),
            Action::BlockedApp(_) | Action::OpenRemovalTool(_) => Some("noncompliant"),
            Action::Hide | Action::SetLanguage(_) | Action::AnswerPrompt { .. } => None,
        },
        Entry::Submenu { icon, .. } => match *icon {
            "preferences-system" => Some("settings"),
            "action-unavailable" => Some("noncompliant"),
            "help-about" => Some("info"),
            "system-software-update" => Some("update"),
            _ => None,
        },
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    /// Text that can't be chosen (status lines, support contact).
    Label(String),
    Separator,
    Item {
        label: String,
        enabled: bool,
        icon: IconName,
        action: Action,
        /// The entry a double-click or Enter opens (drawn bold where the desktop does that).
        default: bool,
    },
    Submenu {
        label: String,
        icon: IconName,
        entries: Vec<Entry>,
    },
}

/// The menu for a status (`None`: the agent isn't reachable) and the temporary admin rights
/// state (`None`: the agent doesn't offer it, e.g. an older agent).
pub fn build(
    status: Option<&Status>,
    admin: Option<&AdminAccess>,
    now: DateTime<Utc>,
) -> Vec<Entry> {
    build_with(status, admin, None, now)
}

/// Being signed in to work apps: who as, their apps, and the way out or back in.
fn work_apps(s: &TrayStatus) -> Vec<Entry> {
    let item = |label: String, icon: IconName, action: Action| Entry::Item {
        label,
        enabled: true,
        icon,
        action,
        default: false,
    };
    match s.state {
        SessionState::Active => {
            let name = match (&s.display_name, &s.username) {
                (Some(d), Some(u)) => format!("{d} ({u})"),
                (d, u) => d.clone().or(u.clone()).unwrap_or_default(),
            };
            let mut m = vec![Entry::Label(trf(
                "Signed in to work apps as {name}",
                &[("name", &name)],
            ))];
            if let Some(u) = s.apps_url.as_ref().filter(|u| safe_link(u)) {
                m.push(item(
                    tr("Open my work apps"),
                    "applications-internet",
                    Action::OpenApps(u.clone()),
                ));
            }
            m.push(item(
                tr("Sign out of work apps"),
                "system-log-out",
                Action::SsoSignout,
            ));
            m
        }
        SessionState::SignedOut => vec![item(
            tr("Sign in to work apps"),
            "system-users",
            Action::SsoSignin,
        )],
        SessionState::NotAllowed => {
            vec![Entry::Label(tr(
                "Work apps aren't available on this device right now",
            ))]
        }
        SessionState::Ended => vec![Entry::Label(tr(
            "Signed out of work apps by your IT department",
        ))],
        SessionState::Off | SessionState::NotLinked | SessionState::Unknown => vec![],
    }
}

/// The question before updates and restarts, there for as long as something waits: what it says
/// and its answers, so it can be answered without any notification.
fn update_prompt(p: &UpdatePrompt, now: DateTime<Utc>) -> Entry {
    let v = crate::prompt::view(p, now);
    let mut entries: Vec<Entry> = v
        .body
        .lines()
        .map(|l| Entry::Label(l.to_string()))
        .collect();
    let answer = |label: String, later: Option<String>| Entry::Item {
        label,
        enabled: true,
        icon: "",
        action: Action::AnswerPrompt {
            id: p.id.clone(),
            later,
        },
        default: false,
    };
    if v.now.is_some() || !v.later.is_empty() {
        entries.push(Entry::Separator);
    }
    entries.extend(v.now.map(|l| answer(l, None)));
    entries.extend(v.later.into_iter().map(|(kind, l)| answer(l, Some(kind))));
    Entry::Submenu {
        label: crate::prompt::menu_label(p, now),
        icon: "system-software-update",
        entries,
    }
}

/// Removal from management: ask, wait for the answer, or the time left before the device leaves.
fn removal(r: &RemovalStatus) -> Vec<Entry> {
    let item = |label: String, action: Action| Entry::Item {
        label,
        enabled: true,
        icon: "mail-send",
        action,
        default: false,
    };
    if let Some(secs) = r.leaving_secs {
        return vec![Entry::Label(trf(
            "This device leaves management in {duration}",
            &[("duration", &text::leaving_label(secs))],
        ))];
    }
    match r.request.as_ref().map(|q| q.state) {
        Some(RequestState::Pending) => vec![
            Entry::Label(tr("Removal requested, waiting for your IT department")),
            item(tr("Withdraw removal request"), Action::WithdrawRemoval),
        ],
        _ if r.can_request => vec![item(
            tr("Request removal from management…"),
            Action::RequestRemoval,
        )],
        _ => vec![],
    }
}

/// [`build`] with the sign-in to work apps (`None`: not offered or not known).
pub fn build_with(
    status: Option<&Status>,
    admin: Option<&AdminAccess>,
    sso: Option<&TrayStatus>,
    now: DateTime<Utc>,
) -> Vec<Entry> {
    let (head, _) = text::headline(status);
    let mut m = vec![Entry::Label(head)];
    if let Some(s) = status.filter(|s| s.enrolled) {
        m.push(Entry::Label(text::sync_line(s, now)));
        if let Some(p) = &s.prompt {
            m.push(update_prompt(p, now));
        }
        if let Some(n) = &s.startup_pin {
            m.push(Entry::Item {
                label: if n.pin {
                    tr("Set startup PIN…")
                } else {
                    tr("Set up disk unlock…")
                },
                enabled: true,
                icon: "dialog-password",
                action: Action::SetStartupPin,
                default: false,
            });
        }
        let settings = text::sorted(&s.settings);
        if !settings.is_empty() {
            m.push(Entry::Submenu {
                label: trf("Settings ({count})", &[("count", &settings.len())]),
                icon: "preferences-system",
                entries: settings
                    .iter()
                    .map(|x| {
                        Entry::Label(format!(
                            "{}  {}",
                            text::state_mark(x.state),
                            text::setting_line(x, &s.settings)
                        ))
                    })
                    .collect(),
            });
        }
        if let Some(b) = s.blocked.as_ref().filter(|b| {
            !b.items.is_empty() && b.styles.contains(&mdm_core::app_control::UserStyle::Tray)
        }) {
            m.push(Entry::Submenu {
                label: trf("Blocked apps ({count})", &[("count", &b.items.len())]),
                icon: "action-unavailable",
                entries: b
                    .items
                    .iter()
                    .map(|i| Entry::Item {
                        label: text::blocked_line(i),
                        enabled: true,
                        icon: "",
                        action: Action::BlockedApp(i.id.clone()),
                        default: false,
                    })
                    .collect(),
            });
        }
        if s.signin_factors {
            m.push(Entry::Item {
                label: tr("Sign-in security…"),
                enabled: true,
                icon: "security-high",
                action: Action::SigninSecurity,
                default: false,
            });
        }
        let work = sso.map(work_apps).unwrap_or_default();
        if !work.is_empty() {
            m.push(Entry::Separator);
            m.extend(work);
            m.push(Entry::Separator);
        }
        if s.ui.show_app_store {
            m.push(Entry::Item {
                label: tr("Open App Store"),
                enabled: true,
                icon: "system-software-install",
                action: Action::OpenStore,
                default: false,
            });
        }
        m.push(Entry::Separator);
        if let Some(n) = &s.network_check {
            m.push(Entry::Item {
                label: if n.running {
                    tr("Troubleshooting the connection…")
                } else {
                    tr("Troubleshoot connection…")
                },
                enabled: !n.running,
                icon: "network-wired",
                action: Action::TroubleshootConnection,
                default: false,
            });
        }
        if s.ui.show_sync_button {
            m.push(Entry::Item {
                label: if text::checking(s) {
                    tr("Checking…")
                } else {
                    tr("Sync now")
                },
                enabled: !text::checking(s),
                icon: "view-refresh",
                action: Action::SyncNow,
                default: false,
            });
        }
    } else {
        m.push(Entry::Separator);
    }
    if let Some(a) = admin {
        match a.current.as_ref().filter(|c| !c.state.is_final()) {
            Some(c) => {
                if let Some(line) = text::admin_line(a) {
                    m.push(Entry::Label(line));
                }
                m.push(Entry::Item {
                    label: if c.state == GrantState::Granted {
                        tr("Give admin rights back now")
                    } else {
                        tr("Withdraw admin rights request")
                    },
                    enabled: true,
                    icon: "changes-prevent",
                    action: Action::EndAdmin,
                    default: false,
                });
                m.push(Entry::Separator);
            }
            None if a.available => {
                m.push(Entry::Item {
                    label: tr("Request admin rights…"),
                    enabled: true,
                    icon: "dialog-password",
                    action: Action::RequestAdmin,
                    default: false,
                });
                m.push(Entry::Separator);
            }
            None => {}
        }
    }
    m.push(Entry::Item {
        label: tr("Device status…"),
        enabled: true,
        icon: "dialog-information",
        action: Action::Details,
        default: true,
    });
    // Security entries: a startup PIN that may be changed, and the password (through MyDM for an
    // account MyDM sign-in made, otherwise the OS's own settings).
    if let Some(s) = status.filter(|s| s.enrolled) {
        if s.startup_pin_change.is_some() {
            m.push(Entry::Item {
                label: tr("Change startup PIN…"),
                enabled: true,
                icon: "dialog-password",
                action: Action::ChangeStartupPin,
                default: false,
            });
        }
        m.push(Entry::Item {
            label: tr("Change password…"),
            enabled: true,
            icon: "dialog-password",
            action: Action::ChangePassword,
            default: false,
        });
    }
    for w in status.iter().flat_map(|s| &s.removal_tools) {
        m.push(Entry::Item {
            label: trf("Remove {program}…", &[("program", &w.program)]),
            enabled: true,
            icon: "edit-delete",
            action: Action::OpenRemovalTool(
                std::iter::once(&w.path).chain(&w.args).cloned().collect(),
            ),
            default: false,
        });
    }
    if let Some(r) = status.and_then(|s| s.removal.as_ref()) {
        m.extend(removal(r));
    }
    let helpdesk = status.and_then(|s| s.helpdesk.as_ref());
    let contact = status.and_then(|s| s.ui.support_contact.as_ref());
    if helpdesk.is_some() || contact.is_some() {
        m.push(Entry::Separator);
    }
    if let Some(h) = helpdesk {
        m.push(Entry::Label(
            h.name.clone().unwrap_or_else(|| tr("IT support")),
        ));
        if let Some(p) = &h.phone {
            m.push(Entry::Label(trf("Phone: {phone}", &[("phone", p)])));
        }
        if let Some(e) = &h.email {
            m.push(Entry::Item {
                label: trf("Email {address}", &[("address", e)]),
                enabled: true,
                icon: "mail-send",
                action: Action::Open(format!("mailto:{e}")),
                default: false,
            });
        }
        if let Some(w) = &h.website {
            m.push(Entry::Item {
                label: tr("Open the helpdesk website"),
                enabled: true,
                icon: "internet-web-browser",
                action: Action::Open(w.clone()),
                default: false,
            });
        }
        if let Some(t) = &h.hours {
            m.push(Entry::Label(trf("Hours: {hours}", &[("hours", t)])));
        }
    } else if let Some(c) = contact {
        m.push(Entry::Label(trf(
            "IT support: {contact}",
            &[("contact", c)],
        )));
    }
    m.push(Entry::Separator);
    m.push(language_menu());
    m.push(about_item());
    m.push(Entry::Item {
        label: tr("Hide until next sign-in"),
        enabled: true,
        icon: "window-close",
        action: Action::Hide,
        default: false,
    });
    m
}

/// Language: the system language, or one the apps ship, the current choice marked with a tick
/// (PLAN.md, "Languages and translations").
pub fn language_menu() -> Entry {
    let chosen = i18n::saved_choice();
    let mut entries = vec![choice(tr("System language"), chosen.is_none(), None)];
    for (tag, name) in i18n::LANGUAGES {
        entries.push(choice(
            name.to_string(),
            chosen.as_deref() == Some(*tag),
            Some(*tag),
        ));
    }
    Entry::Submenu {
        label: tr("Language"),
        icon: "preferences-desktop-locale",
        entries,
    }
}

/// About MyDM: opens the information window's About tab (version, copyright and licence, and
/// the project's home, `crate::about`).
pub fn about_item() -> Entry {
    Entry::Item {
        label: tr("About MyDM…"),
        enabled: true,
        icon: "help-about",
        action: Action::About,
        default: false,
    }
}

fn choice(name: String, on: bool, tag: Option<&'static str>) -> Entry {
    Entry::Item {
        label: if on { format!("✓ {name}") } else { name },
        enabled: true,
        icon: "",
        action: Action::SetLanguage(tag),
        default: false,
    }
}

/// A link the tray may hand to the desktop: only `mailto:` with a plain address or `https://`.
pub fn safe_link(link: &str) -> bool {
    match link.strip_prefix("mailto:") {
        Some(e) => mdm_core::local::valid_email(e),
        None => mdm_core::local::valid_website(link),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mdm_core::local::{Compliance, StoreApp, StoreState};

    fn labels(m: &[Entry]) -> Vec<String> {
        m.iter()
            .map(|e| match e {
                Entry::Label(l) => l.clone(),
                Entry::Separator => "-".into(),
                Entry::Item { label, .. } | Entry::Submenu { label, .. } => label.clone(),
            })
            .collect()
    }

    #[test]
    fn every_picture_is_an_icon_in_every_set() {
        let entries = [
            Action::SyncNow,
            Action::Details,
            Action::OpenStore,
            Action::Open("mailto:it@example.org".into()),
            Action::Open("https://help.example.org".into()),
            Action::RequestAdmin,
            Action::EndAdmin,
            Action::SetStartupPin,
            Action::SigninSecurity,
            Action::SsoSignin,
            Action::SsoSignout,
            Action::TroubleshootConnection,
            Action::OpenApps("https://mdm.example.org/sso/account".into()),
            Action::BlockedApp("x".into()),
            Action::OpenRemovalTool(vec!["x".into()]),
        ]
        .map(|action| Entry::Item {
            label: String::new(),
            enabled: true,
            icon: "",
            action,
            default: false,
        });
        for e in &entries {
            let kind = picture(e).expect("a picture");
            assert!(mdm_core::store_icons::EXTRA.contains(&kind), "{kind}");
        }
        assert_eq!(picture(&entries[3]), Some("mail"));
    }

    #[test]
    fn removal_is_asked_for_waited_for_and_announced() {
        let _g = crate::text::tests::LANG_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        i18n::set_language("en");
        let menu = |r: Option<RemovalStatus>| {
            let s = Status {
                enrolled: true,
                removal: r,
                ..Default::default()
            };
            labels(&build(Some(&s), None, Utc::now()))
        };
        let ask = "Request removal from management…".to_string();
        assert!(!menu(None).contains(&ask));
        let mut r = RemovalStatus {
            can_request: true,
            ..Default::default()
        };
        assert!(menu(Some(r.clone())).contains(&ask));
        r.can_request = false;
        r.request = Some(mdm_core::removal::RemovalRequest {
            id: Default::default(),
            state: RequestState::Pending,
            requested_at: Utc::now(),
            decided_at: None,
            note: None,
        });
        let m = menu(Some(r.clone()));
        assert!(m.contains(&"Withdraw removal request".to_string()) && !m.contains(&ask));
        r.leaving_secs = Some(61);
        let m = menu(Some(r));
        assert!(m.contains(&"This device leaves management in 2 minutes".to_string()));
        assert!(!m.contains(&"Withdraw removal request".to_string()));
    }

    #[test]
    fn waiting_updates_can_be_answered_from_the_menu() {
        let _g = crate::text::tests::LANG_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        i18n::set_language("en");
        let now = Utc::now();
        let mut s = Status {
            enrolled: true,
            ..Default::default()
        };
        let asked = |s: &Status| {
            build(Some(s), None, now).into_iter().find_map(|e| match e {
                Entry::Submenu {
                    label,
                    icon: "system-software-update",
                    entries,
                } => Some((label, entries)),
                _ => None,
            })
        };
        assert_eq!(asked(&s), None);
        s.prompt = Some(UpdatePrompt {
            id: "a".into(),
            names: vec!["Zoom".into()],
            snoozes_left: 1,
            later: vec![mdm_core::local::LaterChoice {
                kind: "one_hour".into(),
                until: now + chrono::Duration::hours(1),
            }],
            ..Default::default()
        });
        let (label, entries) = asked(&s).expect("the question");
        assert_eq!(label, "Updates are ready");
        assert_eq!(
            labels(&entries)[..],
            [
                "Zoom",
                "Installing closes these apps if they are open.",
                "You can put it off 1 more time.",
                "-",
                "Install now",
                "In 1 hour",
            ]
        );
        assert!(matches!(
            &entries[5],
            Entry::Item { action: Action::AnswerPrompt { id, later: Some(l) }, .. }
                if id == "a" && l == "one_hour"
        ));
        // Only waiting for the charger: nothing to choose.
        s.prompt = Some(UpdatePrompt {
            restart: true,
            needs_power: Some(30),
            ..Default::default()
        });
        let (_, entries) = asked(&s).expect("the reason");
        assert!(entries.iter().all(|e| matches!(e, Entry::Label(_))));
    }

    #[test]
    fn work_apps_show_who_is_signed_in_and_the_way_out() {
        let _g = crate::text::tests::LANG_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        i18n::set_language("en");
        let s = Status {
            enrolled: true,
            ..Default::default()
        };
        let menu = |w: &TrayStatus| labels(&build_with(Some(&s), None, Some(w), Utc::now()));
        let mut w = TrayStatus {
            state: SessionState::Active,
            username: Some("ana".into()),
            display_name: Some("Ana Tan".into()),
            apps_url: Some("https://mdm.example.org/sso/account".into()),
            certificates: None,
        };
        assert_eq!(
            menu(&w)[2..7],
            [
                "-",
                "Signed in to work apps as Ana Tan (ana)",
                "Open my work apps",
                "Sign out of work apps",
                "-"
            ]
        );
        // Never a link that isn't a plain website.
        w.apps_url = Some("file:///etc/passwd".into());
        assert!(!menu(&w).contains(&"Open my work apps".to_string()));
        w.state = SessionState::SignedOut;
        assert!(menu(&w).contains(&"Sign in to work apps".to_string()));
        let plain = labels(&build(Some(&s), None, Utc::now()));
        for x in [
            SessionState::Off,
            SessionState::NotLinked,
            SessionState::Unknown,
        ] {
            w.state = x;
            assert_eq!(menu(&w), plain);
        }
    }

    #[test]
    fn same_entries_in_the_same_order() {
        let _g = crate::text::tests::LANG_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        i18n::set_language("en");
        let mut s = Status {
            enrolled: true,
            compliance: Compliance::Compliant,
            ..Default::default()
        };
        s.apps.push(StoreApp {
            id: "7zip".into(),
            name: "7-Zip".into(),
            version: None,
            installed_version: None,
            state: StoreState::Available,
            detail: None,
            progress: None,
            kind: None,
            ..Default::default()
        });
        s.ui.support_contact = Some("ext. 4357".into());
        let m = build(Some(&s), None, Utc::now());
        assert_eq!(
            labels(&m),
            [
                "This device meets your organization's policy",
                "Last sync never",
                "Open App Store",
                "-",
                "Sync now",
                "Device status…",
                "Change password…",
                "-",
                "IT support: ext. 4357",
                "-",
                "Language",
                "About MyDM…",
                "Hide until next sign-in"
            ]
        );
        // Helpdesk details replace the plain support contact; only what was filled in shows.
        s.helpdesk = Some(mdm_core::local::Helpdesk {
            name: Some("IT Service Desk".into()),
            phone: Some("4357".into()),
            email: Some("help@example.com".into()),
            ..Default::default()
        });
        let m = build(Some(&s), None, Utc::now());
        assert_eq!(
            labels(&m)[8..],
            [
                "IT Service Desk",
                "Phone: 4357",
                "Email help@example.com",
                "-",
                "Language",
                "About MyDM…",
                "Hide until next sign-in"
            ]
        );
        assert!(m.iter().any(|e| matches!(e, Entry::Item { action: Action::Open(l), .. } if l == "mailto:help@example.com")));
        assert!(m.iter().any(|e| matches!(
            e,
            Entry::Item {
                action: Action::About,
                ..
            }
        )));
        assert!(safe_link("mailto:help@example.com"));
        assert!(!safe_link("mailto:a@b.com?attach=/etc/passwd"));
        assert!(!safe_link("file:///etc/passwd"));
        // Temporary admin rights: a request entry when offered, the state and "give back" while
        // a request or grant is open; nothing from an agent that doesn't offer them.
        let mut a = AdminAccess {
            available: true,
            ..Default::default()
        };
        let m = build(Some(&s), Some(&a), Utc::now());
        assert_eq!(labels(&m)[4..7], ["Sync now", "Request admin rights…", "-"]);
        assert!(m.iter().any(|e| matches!(
            e,
            Entry::Item {
                action: Action::RequestAdmin,
                ..
            }
        )));
        a.available = false;
        let m = build(Some(&s), Some(&a), Utc::now());
        assert!(!m.iter().any(|e| matches!(
            e,
            Entry::Item {
                action: Action::RequestAdmin,
                ..
            }
        )));
        // A startup PIN that may be changed: its entry before the password entry.
        s.startup_pin_change = Some(mdm_core::local::StartupPinNeeded {
            min_length: 6,
            max_length: 20,
            pin: true,
            passphrase: false,
        });
        let m = build(Some(&s), None, Utc::now());
        let l = labels(&m);
        let at = l.iter().position(|x| x == "Change startup PIN…").unwrap();
        assert_eq!(l[at + 1], "Change password…");
        // The agent unreachable: status, details and hide only.
        let m = build(None, None, Utc::now());
        assert_eq!(
            labels(&m)[1..],
            [
                "-",
                "Device status…",
                "-",
                "Language",
                "About MyDM…",
                "Hide until next sign-in"
            ]
        );
    }

    #[test]
    fn a_program_only_its_maker_can_remove_gets_an_entry() {
        let s = Status {
            enrolled: true,
            removal_tools: vec![mdm_core::removal_tools::Waiting {
                program: "McAfee LiveSafe".into(),
                maker: "McAfee".into(),
                path: "C:\\x\\MCPR.exe".into(),
                args: vec!["/x".into()],
            }],
            ..Default::default()
        };
        let m = build(Some(&s), None, Utc::now());
        assert!(m.iter().any(
            |e| matches!(e, Entry::Item { label, action: Action::OpenRemovalTool(p), .. }
            if label == "Remove McAfee LiveSafe…" && p[0].ends_with("MCPR.exe") && p[1] == "/x")
        ));
    }
}
