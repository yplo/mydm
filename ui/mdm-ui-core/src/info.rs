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
    /// Label of the check box that makes the next switch apply only to this device (the
    /// settings sync tab, when it has switches).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub choice_scope: Option<String>,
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
    /// An on/off switch for a part of settings sync. Switching it runs the action
    /// `choose:<part>:on|off`, with `:here` when the window's [`Tab::choice_scope`] box is ticked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub switch: Option<Switch>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Switch {
    /// `kind:…`, `app:…` or `browser:…` (`mdm_user_sync::choices`).
    pub part: String,
    pub on: bool,
    /// The choice is this device's own.
    pub here: bool,
}

/// The action a switch runs.
pub fn choose_action(part: &str, on: bool, here: bool) -> String {
    format!(
        "choose:{part}:{}{}",
        if on { "on" } else { "off" },
        if here { ":here" } else { "" }
    )
}

/// The parts of `choose:<part>:on|off[:here]`; `None` for anything else.
pub fn parse_choose(action: &str) -> Option<(String, bool, bool)> {
    let rest = action.strip_prefix("choose:")?;
    let (rest, here) = match rest.strip_suffix(":here") {
        Some(r) => (r, true),
        None => (rest, false),
    };
    let (part, state) = rest.rsplit_once(':')?;
    let on = match state {
        "on" => true,
        "off" => false,
        _ => return None,
    };
    (!part.is_empty() && part.len() <= 80 && !part.contains(char::is_whitespace))
        .then(|| (part.to_string(), on, here))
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
    /// What the person can switch on or off, within the policy (empty: an older client).
    pub parts: Vec<SyncPart>,
}

/// One part of settings sync the person can switch (`mdm_user_sync::choices::Part`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SyncPart {
    /// `kind:<family>`, `app:<id>` or `browser:<id>`.
    pub id: String,
    /// The app's or browser's name (kinds are named here, [`part_name`]).
    pub label: String,
    pub on: bool,
    pub here: bool,
    /// For an app: whether it was found on this device.
    pub found: Option<bool>,
}

/// A kind part's plain name.
pub fn part_name(id: &str) -> String {
    match id {
        "kind:windows.shell_layout" => tr("Taskbar and Start"),
        "kind:windows.settings" => tr("Windows settings"),
        "kind:browser.settings" => tr("Browser settings"),
        "kind:keepass" => "KeePass".to_string(),
        other => kind_name(other.strip_prefix("kind:").unwrap_or(other)),
    }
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
        switch: None,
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
        if s.reenrollment_needed.is_some() {
            rows.push(Row {
                switch: None,
                label: tr("Re-enrollment needed"),
                value: text::reenroll_body(),
                tone: Some(tone(Tone::Attention)),
            });
        }
        if let Some(value) = text::no_contact_body(s) {
            rows.push(Row {
                switch: None,
                label: tr("No contact for a long time"),
                value,
                tone: Some(tone(Tone::Attention)),
            });
        }
        rows.push(Row {
            switch: None,
            label: tr("Last sync"),
            value: text::sync_line(s, now),
            tone: s.last_error.as_ref().map(|_| tone(Tone::Attention)),
        });
        if let Some(e) = &s.last_error {
            rows.push(Row {
                switch: None,
                label: tr("Last error"),
                value: e.chars().take(300).collect(),
                tone: Some(tone(Tone::Attention)),
            });
        }
        if let Some(srv) = &s.server {
            rows.push(row(tr("Managed by"), srv.clone()));
        }
        if s.games_reported {
            rows.push(row(
                tr("Installed games"),
                tr("Your organization can see which games are installed on this device."),
            ));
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
        choice_scope: None,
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
                switch: None,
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
        choice_scope: None,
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
                switch: None,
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
                switch: None,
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
    if !y.parts.is_empty() {
        sections.extend(part_sections(y));
    } else if !y.kinds.is_empty() {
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
    if y.parts.is_empty() && !y.apps.is_empty() {
        sections.push(Section {
            title: tr("Apps found on this PC"),
            rows: y
                .apps
                .iter()
                .map(|(name, found)| Row {
                    switch: None,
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
        choice_scope: (!y.parts.is_empty()).then(|| tr("Only on this PC")),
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

/// The switches of the settings sync tab: kinds of data with how many items each has, apps with
/// whether they are here, browsers.
fn part_sections(y: &SyncSummary) -> Vec<Section> {
    // Items per part, counted over the providers a kind stands for.
    let count = |id: &str| -> Option<usize> {
        let fam = id.strip_prefix("kind:")?;
        let n: usize = y
            .kinds
            .iter()
            .filter(|(k, _)| {
                let f = k.split('@').next().unwrap_or(k);
                f == fam
                    || (fam == "browser.settings"
                        && matches!(f, "firefox.prefs" | "chromium.prefs" | "browser.profile"))
                    || (fam == "keepass" && f.starts_with("keepass."))
            })
            .map(|(_, n)| n)
            .sum();
        Some(n)
    };
    let switch_row = |p: &SyncPart, label: String, value: String, tone_: Option<String>| Row {
        label,
        value,
        tone: tone_,
        switch: Some(Switch {
            part: p.id.clone(),
            on: p.on,
            here: p.here,
        }),
    };
    let here_note = |p: &SyncPart, v: String| {
        if p.here {
            if v.is_empty() {
                tr("only on this PC")
            } else {
                trf("{value}, only on this PC", &[("value", &v)])
            }
        } else {
            v
        }
    };
    let mut kinds = vec![];
    let mut apps = vec![];
    let mut browsers = vec![];
    for p in &y.parts {
        if p.id.starts_with("kind:") {
            let v = match (p.on, count(&p.id)) {
                (false, _) => tr("Off"),
                (true, Some(n)) if n > 0 => trn(n as i64, "{n} item", "{n} items", &[]),
                _ => String::new(),
            };
            kinds.push(switch_row(p, part_name(&p.id), here_note(p, v), None));
        } else if p.id.starts_with("app:") {
            let found = p.found.unwrap_or(false);
            let v = if !p.on {
                tr("Off")
            } else if found {
                tr("Found")
            } else {
                tr("Not installed")
            };
            let t = tone(if found && p.on { Tone::Good } else { Tone::Off });
            apps.push(switch_row(p, p.label.clone(), here_note(p, v), Some(t)));
        } else {
            let v = if p.on { String::new() } else { tr("Off") };
            browsers.push(switch_row(p, p.label.clone(), here_note(p, v), None));
        }
    }
    let mut out = vec![];
    for (title, rows) in [
        (tr("What is synced"), kinds),
        (tr("Apps"), apps),
        (tr("Browsers"), browsers),
    ] {
        if !rows.is_empty() {
            out.push(Section { title, rows });
        }
    }
    out
}

fn about_tab() -> Tab {
    use crate::about;
    Tab {
        choice_scope: None,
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

        // With the person's choices: switches, counts per part, the box for this PC only.
        let part = |id: &str, label: &str, on: bool, here: bool, found: Option<bool>| SyncPart {
            id: id.into(),
            label: label.into(),
            on,
            here,
            found,
        };
        let y = SyncSummary {
            parts: vec![
                part("kind:windows.settings", "", true, false, None),
                part("kind:windows.shell_layout", "", false, true, None),
                part("app:winmerge", "WinMerge", true, false, Some(true)),
                part("browser:edge", "Microsoft Edge", true, false, None),
            ],
            ..y
        };
        let sync = build(Some(&s), Some(&y), Utc::now()).tabs.remove(2);
        assert_eq!(sync.choice_scope.as_deref(), Some("Only on this PC"));
        let titles: Vec<&str> = sync.sections.iter().map(|x| x.title.as_str()).collect();
        assert_eq!(titles, ["", "What is synced", "Apps", "Browsers"]);
        let kinds = &sync.sections[1].rows;
        assert_eq!(kinds[0].value, "47 items");
        assert_eq!(kinds[1].label, "Taskbar and Start");
        assert_eq!(kinds[1].value, "Off, only on this PC");
        let sw = kinds[1].switch.as_ref().unwrap();
        assert!(!sw.on && sw.here && sw.part == "kind:windows.shell_layout");
        assert_eq!(sync.sections[2].rows[0].value, "Found");
        assert_eq!(
            parse_choose(&choose_action("app:winmerge", false, true)),
            Some(("app:winmerge".into(), false, true))
        );
        assert_eq!(
            parse_choose("choose:browser:edge:on"),
            Some(("browser:edge".into(), true, false))
        );
        assert_eq!(parse_choose("choose:x:maybe"), None);
        assert_eq!(parse_choose("sync_now"), None);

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
