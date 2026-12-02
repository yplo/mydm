//! The tray menu as data, built once here so every desktop shows the same entries in the same order:
//! Windows (notification area), KDE Plasma, GNOME (AppIndicator), Xfce and the others that host a
//! StatusNotifierItem. Each front end only draws it (PLAN.md, "Optional settings view and app store
//! (Windows and Linux)": tray icon with menu).

use crate::i18n::{self, tr, trf};
use crate::text;
use chrono::{DateTime, Utc};
use mdm_core::admin_access::GrantState;
use mdm_core::local::{AdminAccess, Status};

/// What choosing an entry does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    SyncNow,
    /// Open the device status view.
    Details,
    /// Ask for an app store install (the app's id).
    InstallApp(String),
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
    /// Show the apps in this language from now on (`None`: follow the system); saved per user
    /// (`i18n::choose`). Added with the Language menu; front ends redraw after it.
    SetLanguage(Option<&'static str>),
    /// A blocked app (its block id): front ends show what happened and offer Request approval.
    BlockedApp(String),
}

/// A themed icon name (freedesktop names; Windows menus draw none).
pub type IconName = &'static str;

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
    let (head, _) = text::headline(status);
    let mut m = vec![Entry::Label(head)];
    if let Some(s) = status.filter(|s| s.enrolled) {
        m.push(Entry::Label(text::sync_line(s, now)));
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
        if !s.apps.is_empty() {
            m.push(Entry::Submenu {
                label: trf("App store ({count})", &[("count", &s.apps.len())]),
                icon: "system-software-install",
                entries: s
                    .apps
                    .iter()
                    .map(|a| Entry::Item {
                        label: text::store_line(a),
                        enabled: text::store_can_install(a),
                        icon: "",
                        action: Action::InstallApp(a.id.clone()),
                        default: false,
                    })
                    .collect(),
            });
        }
        m.push(Entry::Separator);
        if s.ui.show_sync_button {
            m.push(Entry::Item {
                label: if s.syncing {
                    tr("Syncing…")
                } else {
                    tr("Sync now")
                },
                enabled: !s.syncing,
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
        });
        s.ui.support_contact = Some("ext. 4357".into());
        let m = build(Some(&s), None, Utc::now());
        assert_eq!(
            labels(&m),
            [
                "This device meets your organization's policy",
                "Last sync never",
                "App store (1)",
                "-",
                "Sync now",
                "Device status…",
                "-",
                "IT support: ext. 4357",
                "-",
                "Language",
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
            labels(&m)[7..],
            [
                "IT Service Desk",
                "Phone: 4357",
                "Email help@example.com",
                "-",
                "Language",
                "Hide until next sign-in"
            ]
        );
        assert!(m.iter().any(|e| matches!(e, Entry::Item { action: Action::Open(l), .. } if l == "mailto:help@example.com")));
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
        // The agent unreachable: status, details and hide only.
        let m = build(None, None, Utc::now());
        assert_eq!(
            labels(&m)[1..],
            [
                "-",
                "Device status…",
                "-",
                "Language",
                "Hide until next sign-in"
            ]
        );
    }
}
