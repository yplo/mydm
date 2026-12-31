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
use mdm_core::local::{AppWant, SettingStatus, Status};
use mdm_core::policy::SettingState;
use mdm_core::store_icons;
use serde::{Deserialize, Serialize};

/// Names of the icons a tab or row can carry. Each front end draws them its own way; one that
/// doesn't know a name shows none.
pub const ICONS: [&str; 26] = [
    "status",
    "gear",
    "sync",
    "info",
    "clock",
    "warning",
    "server",
    "device",
    "policy",
    "tag",
    "phone",
    "mail",
    "web",
    "app",
    "certificate",
    "shield",
    "lock",
    "update",
    "network",
    "picture",
    "person",
    "terminal",
    "storage",
    "bookmark",
    "game",
    "code",
];

/// The icon of a setting type.
fn setting_icon(setting_type: &str) -> &'static str {
    let base = setting_type.split('@').next().unwrap_or(setting_type);
    match base {
        "desktop.applications"
        | "desktop.store_app"
        | "windows.pinned_apps"
        | "windows.remove_apps"
        | "desktop.runtime"
        | "linux.apk_package"
        | "freebsd.pkg_package"
        | "linux.k3s_app"
        | "windows.msix_app"
        | "windows.vm_guest_app" => "app",
        "desktop.web_app" | "desktop.device_sso" => "web",
        "windows.shortcuts" => "bookmark",
        "desktop.app_upgrade"
        | "windows.updates"
        | "windows.update_source"
        | "windows.driver_updates"
        | "windows.driver_cleanup"
        | "desktop.driver_package"
        | "freebsd.updates"
        | "mdm.install_plan" => "update",
        "desktop.ca_certificates"
        | "windows.code_signing_trust"
        | "windows.untrusted_certificates" => "certificate",
        "desktop.password"
        | "desktop.screen_lock"
        | "windows.bitlocker"
        | "mdm.disk_encryption"
        | "mdm.offline_codes"
        | "desktop.signin_factor" => "lock",
        "desktop.firewall"
        | "freebsd.pf"
        | "desktop.app_control"
        | "desktop.compliance_profile"
        | "desktop.ransomware_protection"
        | "windows.security_policy"
        | "mdm.agent_protection" => "shield",
        "desktop.network"
        | "mdm.network_recovery"
        | "windows.mapped_drives"
        | "desktop.hosts_entries" => "network",
        "mdm.server_access" | "mdm.content_sources" => "server",
        "desktop.time" | "mdm.signed_time" | "mdm.update_schedule" | "mdm.agent_config" => "clock",
        "desktop.branding" => "picture",
        "desktop.credential_rotation"
        | "desktop.temporary_admin"
        | "desktop.user_signin"
        | "linux.directory_signin" => "person",
        "desktop.user_sync" => "sync",
        "mdm.script" | "desktop.serial_console" => "terminal",
        "mdm.agent_storage" => "storage",
        "mdm.device_naming" => "tag",
        "windows.group_policy" | "windows.admin_templates" => "policy",
        "windows.kiosk" | "linux.kiosk" => "device",
        _ => "gear",
    }
}

/// The icon of a kind of synced data (a provider or a part's id without its `kind:`).
fn kind_icon(id: &str) -> &'static str {
    match id.split('@').next().unwrap_or(id) {
        "git.credentials" => "code",
        "env.tokens" | "cli.tokens" => "terminal",
        "app.settings" => "app",
        "browser.bookmarks" => "bookmark",
        "browser.settings" | "browser.profile" | "firefox.prefs" | "chromium.prefs" => "web",
        "thunderbird.prefs" => "mail",
        "firefox.logins" | "windows.credentials" => "lock",
        "personal.pictures" => "picture",
        "windows.settings" | "windows.shell_layout" => "device",
        x if x.starts_with("keepass") => "lock",
        _ => "gear",
    }
}

/// The whole window.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Info {
    pub title: String,
    pub tabs: Vec<Tab>,
    /// How the apps on the Settings page can be shown (`mydm-tray --info-json` fills it in for
    /// the WinUI 3 window; the other windows show their rows as they are).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub views: Option<crate::view::ViewMenu>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Tab {
    /// `status`, `settings`, `sync`, `about`.
    pub id: String,
    pub title: String,
    /// One of [`ICONS`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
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
    /// One of [`ICONS`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    /// An app's picture, as the id the agent's `store_icon` knows it by; its row is then drawn as
    /// the App Store draws an app.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub picture: Option<String>,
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
    /// `sync_now`, `open_store`, `apply_now` or `open` (with `link`).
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

fn row(icon: &str, label: String, value: impl Into<String>) -> Row {
    Row {
        picture: None,
        switch: None,
        icon: Some(icon.into()),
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
        views: None,
    }
}

fn status_tab(status: Option<&Status>, now: DateTime<Utc>) -> Tab {
    let (head, t) = text::headline(status);
    let mut rows = vec![];
    let mut buttons = vec![];
    if let Some(s) = status.filter(|s| s.enrolled) {
        if s.reenrollment_needed.is_some() {
            rows.push(Row {
                picture: None,
                switch: None,
                icon: Some("warning".into()),
                label: tr("Re-enrollment needed"),
                value: text::reenroll_body(),
                tone: Some(tone(Tone::Attention)),
            });
        }
        if let Some(value) = text::no_contact_body(s) {
            rows.push(Row {
                picture: None,
                switch: None,
                icon: Some("warning".into()),
                label: tr("No contact for a long time"),
                value,
                tone: Some(tone(Tone::Attention)),
            });
        }
        rows.push(Row {
            picture: None,
            switch: None,
            icon: Some("clock".into()),
            label: tr("Last sync"),
            value: text::sync_line(s, now),
            tone: s.last_error.as_ref().map(|_| tone(Tone::Attention)),
        });
        if let Some(e) = &s.last_error {
            rows.push(Row {
                picture: None,
                switch: None,
                icon: Some("warning".into()),
                label: tr("Last error"),
                value: e.chars().take(300).collect(),
                tone: Some(tone(Tone::Attention)),
            });
        }
        if let Some(srv) = &s.server {
            rows.push(row("server", tr("Managed by"), srv.clone()));
        }
        if s.games_reported {
            rows.push(row(
                "game",
                tr("Installed games"),
                tr("Your organization can see which games are installed on this device."),
            ));
        }
        if let Some(d) = &s.device_id {
            rows.push(row("device", tr("Device ID"), d.clone()));
        }
        if let Some(r) = &s.policy_revision {
            rows.push(row("policy", tr("Policy revision"), r.clone()));
        }
        // Also while a round runs: the window then follows that one (`refresh`).
        if s.ui.show_sync_button {
            buttons.push(Button {
                action: "sync_now".into(),
                label: tr("Sync now"),
                link: None,
            });
        }
        if s.ui.show_app_store {
            buttons.push(Button {
                action: "open_store".into(),
                label: tr("Open App Store"),
                link: None,
            });
        }
    }
    if let Some(s) = status {
        rows.push(row("tag", tr("Agent version"), s.agent_version.clone()));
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
        for (icon, label, v) in [
            ("phone", tr("Phone"), &h.phone),
            ("mail", tr("Email"), &h.email),
            ("web", tr("Website"), &h.website),
            ("clock", tr("Hours"), &h.hours),
        ] {
            if let Some(v) = v {
                r.push(row(icon, label, v.clone()));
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
        icon: Some("status".into()),
        title: tr("Status"),
        headline: Some(head),
        tone: Some(tone(t)),
        sections,
        buttons,
    }
}

/// The Settings tab: what needs attention first, then the apps in one list (required, available,
/// pending upgrade), then the other settings by what they are about.
fn settings_tab(s: &Status) -> Tab {
    let sorted = text::sorted(&s.settings);
    let (headline, head_tone) = settings_headline(&sorted);
    let (attention, fine): (Vec<_>, Vec<_>) = sorted
        .into_iter()
        .partition(|x| text::needs_attention(x.state));
    let mut sections = vec![Section {
        title: tr("Needs attention"),
        rows: attention
            .iter()
            .map(|x| Row {
                picture: None,
                switch: None,
                icon: Some("warning".into()),
                label: text::setting_label(x, &s.settings),
                value: reason(x),
                tone: Some(tone(Tone::Attention)),
            })
            .collect(),
    }];
    sections.extend(app_sections(s, &attention, &fine));
    let mut groups: Vec<Section> = GROUPS
        .iter()
        .map(|g| Section {
            title: group_title(g),
            rows: vec![],
        })
        .collect();
    for x in fine.iter().filter(|x| !in_app_list(x)) {
        let g = setting_group(&x.setting_type);
        let i = GROUPS
            .iter()
            .position(|n| *n == g)
            .unwrap_or(GROUPS.len() - 1);
        let certificate = x.setting_type.starts_with("desktop.ca_certificates@");
        groups[i].rows.push(Row {
            picture: None,
            switch: None,
            icon: Some(setting_icon(&x.setting_type).into()),
            // Under "Trusted certificates" the certificate's name says it all.
            label: match &x.name {
                Some(n) if certificate => n.clone(),
                _ => text::setting_label(x, &s.settings),
            },
            value: match (&x.detail, x.state) {
                (Some(d), SettingState::Pending) => {
                    format!("{}: {}", text::state_label(x.state), short(d))
                }
                _ => text::state_label(x.state),
            },
            tone: Some(tone(state_tone(x.state))),
        });
    }
    sections.extend(groups);
    sections.retain(|x| !x.rows.is_empty());
    Tab {
        choice_scope: None,
        id: "settings".into(),
        icon: Some("gear".into()),
        title: tr("Settings"),
        headline: Some(headline),
        tone: Some(tone(head_tone)),
        sections,
        buttons: vec![],
    }
}

fn settings_headline(shown: &[&SettingStatus]) -> (String, Tone) {
    let n = |f: fn(SettingState) -> bool| shown.iter().filter(|x| f(x.state)).count() as i64;
    let bad = n(text::needs_attention);
    let pending = n(|s| s == SettingState::Pending);
    if shown.is_empty() {
        (tr("No settings from your organization yet"), Tone::Off)
    } else if bad > 0 {
        let t = trn(
            bad,
            "{n} setting needs attention",
            "{n} settings need attention",
            &[],
        );
        (t, Tone::Attention)
    } else if pending > 0 {
        let t = trn(
            pending,
            "{n} setting is still being applied",
            "{n} settings are still being applied",
            &[],
        );
        (t, Tone::Busy)
    } else {
        (
            tr("Everything your organization set up is in place"),
            Tone::Good,
        )
    }
}

fn short(d: &str) -> String {
    d.chars().take(200).collect()
}

/// Why a setting needs attention, or whom to ask where the policy keeps the reason back.
fn reason(x: &SettingStatus) -> String {
    match &x.detail {
        Some(d) => short(&text::failure(d)),
        None => tr("Contact your IT support to find out why."),
    }
}

fn state_tone(s: SettingState) -> Tone {
    match s {
        SettingState::Compliant | SettingState::Applied => Tone::Good,
        SettingState::Failed | SettingState::NotAllowed => Tone::Attention,
        SettingState::Pending => Tone::Busy,
        _ => Tone::Off,
    }
}

/// The groups of settings other than apps, in the order shown.
const GROUPS: [&str; 6] = [
    "updates",
    "security",
    "certificates",
    "network",
    "accounts",
    "device",
];

fn group_title(group: &str) -> String {
    match group {
        "updates" => tr("Updates"),
        "security" => tr("Security"),
        "certificates" => tr("Trusted certificates"),
        "network" => tr("Network and connection"),
        "accounts" => tr("Accounts and sign-in"),
        _ => tr("This device"),
    }
}

fn setting_group(setting_type: &str) -> &'static str {
    match setting_type.split('@').next().unwrap_or(setting_type) {
        "windows.updates"
        | "windows.update_source"
        | "windows.driver_updates"
        | "windows.driver_cleanup"
        | "desktop.driver_package"
        | "freebsd.updates"
        | "mdm.update_schedule"
        | "mdm.install_plan" => "updates",
        "desktop.password"
        | "desktop.screen_lock"
        | "desktop.firewall"
        | "freebsd.pf"
        | "windows.bitlocker"
        | "mdm.disk_encryption"
        | "desktop.app_control"
        | "desktop.compliance_profile"
        | "desktop.ransomware_protection"
        | "windows.security_policy"
        | "mdm.agent_protection"
        | "mdm.offline_codes" => "security",
        "desktop.ca_certificates"
        | "windows.code_signing_trust"
        | "windows.untrusted_certificates" => "certificates",
        "desktop.network"
        | "windows.mapped_drives"
        | "mdm.network_recovery"
        | "mdm.server_access"
        | "mdm.content_sources"
        | "mdm.contact_loss"
        | "desktop.hosts_entries" => "network",
        "desktop.credential_rotation"
        | "desktop.temporary_admin"
        | "desktop.user_signin"
        | "desktop.signin_factor"
        | "desktop.device_sso"
        | "desktop.user_sync"
        | "linux.directory_signin" => "accounts",
        _ => "device",
    }
}

/// Whether a setting is shown in the list of apps rather than as a setting of its own.
fn in_app_list(x: &SettingStatus) -> bool {
    x.app.as_ref().is_some_and(|a| a.want != AppWant::Unknown)
}

/// One app, whatever number of settings are about it.
struct AppLine<'a> {
    name: &'a str,
    required: bool,
    offered: bool,
    removed: bool,
    /// The setting the App Store offers it by.
    store_id: Option<&'a str>,
    /// The setting that installs or upgrades it: the agent's `store_icon` knows its picture by
    /// this id too (`appstore::required_icon`), so required apps show their own icon.
    own_id: Option<&'a str>,
    installed: Option<&'a str>,
    /// The version an upgrade is waiting to bring.
    to: Option<&'a str>,
    state: SettingState,
    detail: Option<&'a str>,
}

/// The apps in one list, each app once: with an upgrade waiting it is under **Pending upgrade**
/// (which says when it is required too), else under **Required** or **Available**.
fn app_sections(s: &Status, attention: &[&SettingStatus], fine: &[&SettingStatus]) -> Vec<Section> {
    let key = |x: &SettingStatus| {
        let id = x.app.as_ref().and_then(|a| a.app_id.clone());
        id.unwrap_or_else(|| x.name.as_deref().unwrap_or(&x.id).to_lowercase())
    };
    // An app that needs attention is at the top already.
    let told: Vec<String> = attention
        .iter()
        .filter(|x| in_app_list(x))
        .map(|x| key(x))
        .collect();
    let mut lines: Vec<(String, AppLine)> = vec![];
    for x in fine.iter().filter(|x| in_app_list(x)) {
        let Some(a) = &x.app else { continue };
        let k = key(x);
        if told.contains(&k) {
            continue;
        }
        let i = match lines.iter().position(|(o, _)| *o == k) {
            Some(i) => i,
            None => {
                let line = AppLine {
                    name: x.name.as_deref().unwrap_or(&x.id),
                    required: false,
                    offered: false,
                    removed: false,
                    store_id: None,
                    own_id: None,
                    installed: None,
                    to: None,
                    state: x.state,
                    detail: None,
                };
                lines.push((k, line));
                lines.len() - 1
            }
        };
        let l = &mut lines[i].1;
        // Two settings can spell the app differently: the one that installs it names it.
        if a.want == AppWant::Required {
            l.name = x.name.as_deref().unwrap_or(l.name);
        }
        l.required |= a.want == AppWant::Required;
        l.offered |= a.want == AppWant::Available;
        l.removed |= a.want == AppWant::Removed;
        if a.want == AppWant::Available {
            l.store_id = Some(&x.id);
        }
        // The agent knows an upgrade's picture only where the app is (`ONLY_WHERE_INSTALLED`).
        let known = match a.want {
            AppWant::Required => true,
            AppWant::Upgraded => a.installed_version.is_some(),
            _ => false,
        };
        // The setting that installs it wins over one that only upgrades it.
        if known && (l.own_id.is_none() || a.want == AppWant::Required) {
            l.own_id = Some(&x.id);
        }
        l.installed = l.installed.or(a.installed_version.as_deref());
        if a.upgrade && l.to.is_none() {
            l.to = a.version.as_deref();
        }
        if x.state == SettingState::Pending || (a.want == AppWant::Required && l.to.is_none()) {
            l.state = x.state;
            l.detail = x.detail.as_deref();
        }
    }
    lines.sort_by_key(|(_, l)| l.name.to_lowercase());
    let (mut required, mut available, mut upgrade, mut removed) = (vec![], vec![], vec![], vec![]);
    for (_, l) in &lines {
        let line = |value: String, t: Tone| Row {
            switch: None,
            icon: Some("app".into()),
            // Its own picture, by the setting that offers it or else the one that installs it (the
            // agent falls back to the icon for apps of its kind there); a removed app has none.
            picture: Some(match l.store_id.or(l.own_id.filter(|_| !l.removed)) {
                Some(id) => id.to_string(),
                None => format!("kind:{}", store_icons::picture_for_app(l.name, None).id()),
            }),
            label: l.name.to_string(),
            value,
            tone: Some(tone(t)),
        };
        let here = |v: &str| match v {
            "" => tr("Installed"),
            v => format!("{} · {v}", tr("Installed")),
        };
        match (l.to, l.installed) {
            _ if l.removed => removed.push(line(text::state_label(l.state), state_tone(l.state))),
            (Some(to), Some(from)) => {
                let mut v = trf(
                    "Installed {installed}, offered {version}",
                    &[("installed", &from), ("version", &to)],
                );
                if l.required {
                    v = format!("{v} · {}", tr("Required"));
                }
                if let Some(d) = l.detail.filter(|_| l.state == SettingState::Pending) {
                    v = format!("{v} ({})", short(d));
                }
                upgrade.push(line(v, Tone::Attention));
            }
            (_, Some(v)) if l.required => required.push(line(here(v), Tone::Good)),
            (_, None) if l.required => required.push(match (l.state, l.detail) {
                (SettingState::Pending, Some(d)) => line(
                    format!("{}: {}", tr("Waiting to be installed"), short(d)),
                    Tone::Busy,
                ),
                (SettingState::Pending, None) => line(tr("Waiting to be installed"), Tone::Busy),
                (state, _) => line(text::state_label(state), state_tone(state)),
            }),
            // Where the policy hides the store, only what is installed from it is shown.
            (_, Some(v)) if l.offered => available.push(line(here(v), Tone::Good)),
            (_, None) if l.offered && s.ui.show_app_store => {
                available.push(line(tr("Not installed"), Tone::Off))
            }
            // Only upgraded where it is installed, and up to date or not here: nothing to say.
            _ => {}
        }
    }
    let title = |t: String, rows: &[Row]| format!("{t} ({})", rows.len());
    vec![
        Section {
            title: title(tr("Apps pending upgrade"), &upgrade),
            rows: upgrade,
        },
        Section {
            title: title(tr("Required apps"), &required),
            rows: required,
        },
        Section {
            title: title(tr("Available apps"), &available),
            rows: available,
        },
        Section {
            title: title(tr("Removed apps"), &removed),
            rows: removed,
        },
    ]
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
            "clock",
            tr("Last sync"),
            match y.last_sync {
                Some(t) => text::ago(t, now),
                None => tr("never"),
            },
        )];
        if y.limit > 0 {
            rows.push(Row {
                picture: None,
                switch: None,
                icon: Some("storage".into()),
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
                "app",
                tr("Waiting for an app to close"),
                y.waiting.to_string(),
            ));
        }
        if y.apply_pending {
            rows.push(Row {
                picture: None,
                switch: None,
                icon: Some("device".into()),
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
                let mut named: Vec<(&str, String, usize)> = Vec::new();
                for (k, n) in &y.kinds {
                    let name = kind_name(k);
                    match named.iter_mut().find(|(_, m, _)| *m == name) {
                        Some((_, _, c)) => *c += *n,
                        None => named.push((kind_icon(k), name, *n)),
                    }
                }
                named
                    .into_iter()
                    .map(|(icon, name, n)| {
                        row(icon, name, trn(n as i64, "{n} item", "{n} items", &[]))
                    })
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
                    picture: None,
                    switch: None,
                    icon: Some("app".into()),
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
        icon: Some("sync".into()),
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
        picture: None,
        icon: Some(
            match p.id.split_once(':') {
                Some(("kind", k)) => kind_icon(k),
                Some(("browser", _)) => "web",
                _ => "app",
            }
            .into(),
        ),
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
        icon: Some("info".into()),
        title: tr("About"),
        headline: Some(tr("About MyDM")),
        tone: None,
        sections: vec![Section {
            title: String::new(),
            rows: vec![
                row("tag", tr("Version"), about::VERSION),
                row("info", tr("Copyright"), about::COPYRIGHT),
                row("policy", tr("License"), about::LICENCE),
                row("code", tr("Source code"), about::PROJECT_URL),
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
    use mdm_core::local::{Compliance, SettingApp};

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
            name: None,
            app: None,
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
        // The Status tab opens the store, unless the policy hides it.
        let opens_store = |i: &Info| i.tabs[0].buttons.iter().any(|b| b.action == "open_store");
        assert!(opens_store(&info));
        let mut hidden = s.clone();
        hidden.ui.show_app_store = false;
        assert!(!opens_store(&build(Some(&hidden), None, Utc::now())));
        hidden.ui.show_app_store = true;
        hidden.enrolled = false;
        assert!(!opens_store(&build(Some(&hidden), None, Utc::now())));
        let ids: Vec<&str> = info.tabs.iter().map(|t| t.id.as_str()).collect();
        assert_eq!(ids, ["status", "settings", "sync", "about"]);
        assert_eq!(info.tabs[1].sections[0].title, "Needs attention");
        assert_eq!(info.tabs[1].sections[0].rows[0].value, "nft missing");
        // Every tab and row has an icon the front ends know.
        for t in &info.tabs {
            let rows = t.sections.iter().flat_map(|s| &s.rows);
            for i in rows.map(|r| &r.icon).chain([&t.icon]) {
                assert!(ICONS.contains(&i.as_deref().unwrap()), "{i:?}");
            }
        }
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

    #[test]
    fn settings_are_grouped_and_every_app_is_listed_once() {
        let _g = crate::text::tests::LANG_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::i18n::set_language("en");
        let set = |ty: &str, id: &str, name: Option<&str>, state, app| SettingStatus {
            setting_type: ty.into(),
            id: id.into(),
            state,
            detail: None,
            name: name.map(Into::into),
            app,
        };
        let app = |want, installed: Option<&str>, to: &str, upgrade| {
            Some(SettingApp {
                want,
                version: Some(to.into()),
                installed_version: installed.map(Into::into),
                upgrade,
                app_id: None,
            })
        };
        let ok = SettingState::Compliant;
        const APPS: &str = "desktop.applications@1";
        const STORE: &str = "desktop.store_app@1";
        const UPGRADE: &str = "desktop.app_upgrade@1";
        let mut s = Status {
            enrolled: true,
            compliance: Compliance::Compliant,
            settings: vec![
                set(
                    APPS,
                    "a",
                    Some("Paint"),
                    ok,
                    app(AppWant::Required, Some("1"), "1", false),
                ),
                set(
                    APPS,
                    "b",
                    Some("7-Zip"),
                    SettingState::Pending,
                    app(AppWant::Required, Some("24.08"), "24.09", true),
                ),
                // The same app again, by its upgrade setting.
                set(
                    UPGRADE,
                    "c",
                    Some("7-zip"),
                    ok,
                    app(AppWant::Upgraded, Some("24.08"), "24.09", true),
                ),
                set(
                    UPGRADE,
                    "d",
                    Some("Nowhere"),
                    ok,
                    app(AppWant::Upgraded, None, "2", false),
                ),
                set(
                    STORE,
                    "e",
                    Some("GIMP"),
                    ok,
                    app(AppWant::Available, None, "3", false),
                ),
                set(
                    STORE,
                    "f",
                    Some("Meld"),
                    ok,
                    app(AppWant::Available, Some(""), "3", false),
                ),
                set(
                    APPS,
                    "g",
                    Some("Game"),
                    ok,
                    app(AppWant::Removed, None, "3", false),
                ),
                set(
                    "desktop.ca_certificates@1",
                    "x",
                    Some("Example Root CA"),
                    ok,
                    None,
                ),
                set("mdm.server_access@1", "default", None, ok, None),
                // From an older agent: no name and nothing about the app.
                set(APPS, "old", None, ok, None),
            ],
            ..Default::default()
        };
        s.ui.show_settings = "basic".into();
        s.ui.show_app_store = true;
        let tab = settings_tab(&s);
        let shown = |t: &Tab| -> Vec<(String, Vec<String>)> {
            t.sections
                .iter()
                .map(|x| {
                    let rows = x.rows.iter().map(|r| format!("{} | {}", r.label, r.value));
                    (x.title.clone(), rows.collect())
                })
                .collect()
        };
        let want = |t: &str, rows: &[&str]| {
            (
                t.to_string(),
                rows.iter().map(|r| r.to_string()).collect::<Vec<_>>(),
            )
        };
        assert_eq!(
            shown(&tab),
            [
                want(
                    "Apps pending upgrade (1)",
                    &["7-Zip | Installed 24.08, offered 24.09 · Required"]
                ),
                want("Required apps (1)", &["Paint | Installed · 1"]),
                want(
                    "Available apps (2)",
                    &["GIMP | Not installed", "Meld | Installed"]
                ),
                want("Removed apps (1)", &["Game | OK"]),
                want("Trusted certificates", &["Example Root CA | OK"]),
                want("Network and connection", &["Reaching MyDM | OK"]),
                want("This device", &["Managed apps (old) | OK"]),
            ]
        );
        // Every app is drawn with its own picture, asked for by the setting that offers or
        // installs it; only a removed app falls back to the icon for apps of its kind.
        let pictures: Vec<(String, String)> = tab
            .sections
            .iter()
            .flat_map(|x| &x.rows)
            .filter_map(|r| Some((r.label.clone(), r.picture.clone()?)))
            .collect();
        let picture = |name: &str| {
            pictures
                .iter()
                .find(|(l, _)| l == name)
                .map(|(_, p)| p.as_str())
        };
        assert_eq!(picture("Paint"), Some("a"));
        assert_eq!(picture("7-Zip"), Some("b"));
        assert_eq!(picture("GIMP"), Some("e"));
        assert!(picture("Game").is_some_and(|p| p.starts_with("kind:")));
        assert_eq!(
            tab.headline.as_deref(),
            Some("1 setting is still being applied")
        );
        // A failed app is at the top with its reason, and nowhere else.
        s.settings[1].state = SettingState::Failed;
        let tab = settings_tab(&s);
        assert_eq!(
            shown(&tab)[0],
            want(
                "Needs attention",
                &["Managed apps (7-Zip) | Contact your IT support to find out why."]
            )
        );
        assert!(shown(&tab)
            .iter()
            .all(|(t, _)| !t.contains("pending upgrade")));
        // The store hidden by the policy: what it offers isn't listed.
        s.ui.show_app_store = false;
        let all = format!("{:?}", shown(&settings_tab(&s)));
        assert!(!all.contains("GIMP") && all.contains("Meld"));
    }
}
