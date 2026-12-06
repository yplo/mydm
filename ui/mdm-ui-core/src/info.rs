// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The tray's information window as data (owner, 5 Dec 2026): tabs **Status**, **Settings**,
//! **Settings sync** and **About**, built once here so every front end shows the same thing (the
//! native Windows window, the WinUI 3 window through `mydm-tray --info-json`, the Linux page).
//!
//! The settings sync tab shows only names and counts of what was identified to sync, never a
//! value; its facts come from `mdm_user_sync::summary` ([`SyncSummary`]).

use crate::i18n::{tr, trf, trn};
use crate::text::{self, Tone};
use chrono::{DateTime, Utc};
use mdm_core::local::Status;
use serde::{Deserialize, Serialize};

/// The whole window.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Info {
    pub title: String,
    pub tabs: Vec<Tab>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Tab {
    /// `status`, `settings`, `sync`, `about`.
    pub id: String,
    pub title: String,
    /// One line at the top of the tab, with its tone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub headline: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tone: Option<String>,
    pub sections: Vec<Section>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub buttons: Vec<Button>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Section {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub title: String,
    pub rows: Vec<Row>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Row {
    pub label: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub value: String,
    /// `good`, `attention`, `busy`, `off`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tone: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Button {
    /// `sync_now` or `open` (with `link`).
    pub action: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<String>,
}

/// Where settings sync stands for the signed-in person.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum SyncState {
    /// The policy doesn't turn it on, or the agent or server doesn't offer it.
    #[default]
    Off,
    /// This account isn't linked to a MyDM user yet.
    NotLinked,
    /// On, but the person hasn't chosen a sync password yet.
    NotSetUp,
    /// Set up, but the key isn't open on this device.
    Locked,
    On,
}

/// What the settings sync tab shows (names and counts only).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SyncSummary {
    pub state: SyncState,
    pub last_sync: Option<DateTime<Utc>>,
    pub used: i64,
    pub limit: i64,
    pub conflicts: usize,
    pub waiting: usize,
    /// Items synced per kind (provider name such as `git.credentials@1`), when the key is open.
    pub kinds: Vec<(String, usize)>,
    /// Apps the policy describes and whether each was found on this PC.
    pub apps: Vec<(String, bool)>,
    /// Taskbar pins from another PC were written after Explorer started (Windows): shown with
    /// **Apply now**.
    pub apply_pending: bool,
}

fn tone(t: Tone) -> String {
    match t {
        Tone::Good => "good",
        Tone::Attention => "attention",
        Tone::Busy => "busy",
        Tone::Off => "off",
    }
    .into()
}

fn row(label: String, value: impl Into<String>) -> Row {
    Row {
        label,
        value: value.into(),
        tone: None,
    }
}

/// A sync kind's plain name.
pub fn kind_name(provider: &str) -> String {
    match provider.split('@').next().unwrap_or(provider) {
        "git.credentials" => tr("Git logins"),
        "env.tokens" => tr("Environment tokens"),
        "cli.tokens" => tr("GitHub and GitLab command-line sign-ins"),
        "app.settings" => tr("App settings"),
        "browser.bookmarks" => tr("Bookmarks"),
        "firefox.prefs" | "chromium.prefs" | "browser.profile" => tr("Browser settings"),
        "thunderbird.prefs" => "Thunderbird".to_string(),
        "firefox.logins" => tr("Firefox saved logins"),
        "keepass.databases" | "keepass.settings" => "KeePass".to_string(),
        "windows.credentials" => tr("Windows saved credentials"),
        "windows.settings" | "windows.shell_layout" => tr("Windows settings"),
        "personal.pictures" => tr("Pictures"),
        other => other.to_string(),
    }
}

fn size(b: i64) -> String {
    text::format_size(b.max(0) as u64)
}

/// The window's content.
pub fn build(status: Option<&Status>, sync: Option<&SyncSummary>, now: DateTime<Utc>) -> Info {
    let mut tabs = vec![status_tab(status, now)];
    if let Some(s) = status {
        if s.enrolled && s.ui.show_settings != "off" {
            tabs.push(settings_tab(s));
        }
    }
    if let Some(y) = sync {
        tabs.push(sync_tab(y, now));
    }
    tabs.push(about_tab());
    Info {
        title: "MyDM".to_string(),
        tabs,
    }
}

fn status_tab(status: Option<&Status>, now: DateTime<Utc>) -> Tab {
    let (head, t) = text::headline(status);
    let mut rows = vec![];
    let mut buttons = vec![];
    if let Some(s) = status.filter(|s| s.enrolled) {
        rows.push(Row {
            label: tr("Last sync"),
            value: text::sync_line(s, now),
            tone: s.last_error.as_ref().map(|_| tone(Tone::Attention)),
        });
        if let Some(e) = &s.last_error {
            rows.push(Row {
                label: tr("Last error"),
                value: e.chars().take(300).collect(),
                tone: Some(tone(Tone::Attention)),
            });
        }
        if let Some(srv) = &s.server {
            rows.push(row(tr("Managed by"), srv.clone()));
        }
        if let Some(d) = &s.device_id {
            rows.push(row(tr("Device ID"), d.clone()));
        }
        if let Some(r) = &s.policy_revision {
            rows.push(row(tr("Policy revision"), r.clone()));
        }
        if s.ui.show_sync_button && !s.syncing {
            buttons.push(Button {
                action: "sync_now".into(),
                label: tr("Sync now"),
                link: None,
            });
        }
    }
    if let Some(s) = status {
        rows.push(row(tr("Agent version"), s.agent_version.clone()));
    }
    let mut sections = vec![];
    if !rows.is_empty() {
        sections.push(Section {
            title: String::new(),
            rows,
        });
    }
    if let Some(h) = status.and_then(|s| s.helpdesk.as_ref()) {
        let mut r = vec![];
        for (label, v) in [
            (tr("Phone"), &h.phone),
            (tr("Email"), &h.email),
            (tr("Website"), &h.website),
            (tr("Hours"), &h.hours),
        ] {
            if let Some(v) = v {
                r.push(row(label, v.clone()));
            }
        }
        if !r.is_empty() {
            sections.push(Section {
                title: h.name.clone().unwrap_or_else(|| tr("IT support")),
                rows: r,
            });
        }
    }
    Tab {
        id: "status".into(),
        title: tr("Status"),
        headline: Some(head),
        tone: Some(tone(t)),
        sections,
        buttons,
    }
}

fn settings_tab(s: &Status) -> Tab {
    let rows: Vec<Row> = text::sorted(&s.settings)
        .into_iter()
        .map(|x| {
            let several = s
                .settings
                .iter()
                .filter(|o| o.setting_type == x.setting_type)
                .count()
                > 1;
            let name = text::setting_name(&x.setting_type);
            let label = if several && x.id != "default" {
                format!("{name} ({})", x.id)
            } else {
                name
            };
            let mut value = text::state_label(x.state);
            if text::needs_attention(x.state) {
                if let Some(d) = &x.detail {
                    value = format!("{value}: {}", d.chars().take(200).collect::<String>());
                }
            }
            Row {
                label,
                value,
                tone: Some(tone(if text::needs_attention(x.state) {
                    Tone::Attention
                } else {
                    Tone::Good
                })),
            }
        })
        .collect();
    let headline = if rows.is_empty() {
        Some(tr("No settings from your organization yet"))
    } else {
        None
    };
    Tab {
        id: "settings".into(),
        title: tr("Settings"),
        headline,
        tone: None,
        sections: vec![Section {
            title: String::new(),
            rows,
        }],
        buttons: vec![],
    }
}

fn sync_tab(y: &SyncSummary, now: DateTime<Utc>) -> Tab {
    let (head, t) = match y.state {
        SyncState::Off => (
            tr("Settings sync isn't turned on for this device"),
            Tone::Off,
        ),
        SyncState::NotLinked => (
            tr("Settings sync: this account isn't linked to your work account yet"),
            Tone::Off,
        ),
        SyncState::NotSetUp => (
            tr("Settings sync is available: choose a sync password to turn it on"),
            Tone::Off,
        ),
        SyncState::Locked => (
            tr("Settings sync is locked on this device: type your sync password"),
            Tone::Attention,
        ),
        SyncState::On if y.conflicts > 0 => (
            trn(
                y.conflicts as i64,
                "Settings sync is on; {n} change needs your decision",
                "Settings sync is on; {n} changes need your decision",
                &[],
            ),
            Tone::Attention,
        ),
        SyncState::On => (tr("Settings sync is on"), Tone::Good),
    };
    let mut sections = vec![];
    if matches!(y.state, SyncState::On | SyncState::Locked) {
        let mut rows = vec![row(
            tr("Last sync"),
            match y.last_sync {
                Some(t) => text::ago(t, now),
                None => tr("never"),
            },
        )];
        if y.limit > 0 {
            rows.push(Row {
                label: tr("Storage"),
                value: trf(
                    "{used} of {limit}",
                    &[("used", &size(y.used)), ("limit", &size(y.limit))],
                ),
                tone: (y.used * 10 >= y.limit * 9).then(|| tone(Tone::Attention)),
            });
        }
        if y.waiting > 0 {
            rows.push(row(
                tr("Waiting for an app to close"),
                y.waiting.to_string(),
            ));
        }
        if y.apply_pending {
            rows.push(Row {
                label: tr("Taskbar pins"),
                value: tr("Changed: shown at your next sign-in, or now with Apply now (open File Explorer windows close)"),
                tone: Some(tone(Tone::Attention)),
            });
        }
        sections.push(Section {
            title: String::new(),
            rows,
        });
    }
    if !y.kinds.is_empty() {
        sections.push(Section {
            title: tr("What is synced"),
            // Kinds that share a plain name (Windows settings and the taskbar layout, the
            // browsers' settings) are counted together, in the order first seen.
            rows: {
                let mut named: Vec<(String, usize)> = Vec::new();
                for (k, n) in &y.kinds {
                    let name = kind_name(k);
                    match named.iter_mut().find(|(m, _)| *m == name) {
                        Some((_, c)) => *c += *n,
                        None => named.push((name, *n)),
                    }
                }
                named
                    .into_iter()
                    .map(|(name, n)| row(name, trn(n as i64, "{n} item", "{n} items", &[])))
                    .collect()
            },
        });
    }
    if !y.apps.is_empty() {
        sections.push(Section {
            title: tr("Apps found on this PC"),
            rows: y
                .apps
                .iter()
                .map(|(name, found)| Row {
                    label: name.clone(),
                    value: if *found {
                        tr("Found")
                    } else {
                        tr("Not installed")
                    },
                    tone: Some(tone(if *found { Tone::Good } else { Tone::Off })),
                })
                .collect(),
        });
    }
    Tab {
        id: "sync".into(),
        title: tr("Settings sync"),
        headline: Some(head),
        tone: Some(tone(t)),
        sections,
        buttons: if y.apply_pending {
            vec![Button {
                action: "apply_now".into(),
                label: tr("Apply now"),
                link: None,
            }]
        } else {
            vec![]
        },
    }
}

fn about_tab() -> Tab {
    use crate::about;
    Tab {
        id: "about".into(),
        title: tr("About"),
        headline: Some(tr("About MyDM")),
        tone: None,
        sections: vec![Section {
            title: String::new(),
            rows: vec![
                row(tr("Version"), about::VERSION),
                row(tr("Copyright"), about::COPYRIGHT),
                row(tr("License"), about::LICENCE),
                row(tr("Source code"), about::PROJECT_URL),
            ],
        }],
        buttons: vec![Button {
            action: "open".into(),
            label: tr("Source code and license on GitHub"),
            link: Some(about::PROJECT_URL.into()),
        }],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mdm_core::local::{Compliance, SettingStatus};
    use mdm_core::policy::SettingState;

    #[test]
    fn tabs_follow_the_status_and_hide_values() {
        let _g = crate::text::tests::LANG_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::i18n::set_language("en");
        let mut s = Status {
            enrolled: true,
            compliance: Compliance::NonCompliant,
            agent_version: "26.12.5".into(),
            server: Some("https://mdm.example".into()),
            ..Default::default()
        };
        s.settings.push(SettingStatus {
            setting_type: "desktop.firewall@1".into(),
            id: "default".into(),
            state: SettingState::Failed,
            detail: Some("nft missing".into()),
        });
        let y = SyncSummary {
            state: SyncState::On,
            used: 1 << 20,
            limit: 10 << 20,
            kinds: vec![
                ("git.credentials@1".into(), 2),
                ("windows.settings@1".into(), 47),
                ("windows.shell_layout@1".into(), 2),
            ],
            apps: vec![("WinMerge".into(), true), ("PuTTY".into(), false)],
            ..Default::default()
        };
        let info = build(Some(&s), Some(&y), Utc::now());
        let ids: Vec<&str> = info.tabs.iter().map(|t| t.id.as_str()).collect();
        assert_eq!(ids, ["status", "settings", "sync", "about"]);
        assert_eq!(
            info.tabs[1].sections[0].rows[0].value,
            "Needs attention: nft missing"
        );
        let sync = &info.tabs[2];
        assert_eq!(sync.headline.as_deref(), Some("Settings sync is on"));
        assert_eq!(sync.sections[1].rows[0].value, "2 items");
        // Kinds with the same plain name share one row.
        assert_eq!(sync.sections[1].rows.len(), 2);
        assert_eq!(sync.sections[1].rows[1].label, "Windows settings");
        assert_eq!(sync.sections[1].rows[1].value, "49 items");
        assert_eq!(sync.sections[2].rows[1].value, "Not installed");
        assert!(sync.buttons.is_empty());
        // Pins written after Explorer started: a row and Apply now.
        let y = SyncSummary {
            apply_pending: true,
            ..y
        };
        let sync = build(Some(&s), Some(&y), Utc::now()).tabs.remove(2);
        assert_eq!(sync.buttons[0].action, "apply_now");
        assert!(sync.sections[0]
            .rows
            .iter()
            .any(|r| r.label == "Taskbar pins"));

        // Without settings sync and with the settings list turned off: two tabs.
        s.ui.show_settings = "off".into();
        let ids: Vec<String> = build(Some(&s), None, Utc::now())
            .tabs
            .into_iter()
            .map(|t| t.id)
            .collect();
        assert_eq!(ids, ["status", "about"]);
        // The agent not running: status and about only.
        assert_eq!(build(None, None, Utc::now()).tabs.len(), 2);
    }
}
