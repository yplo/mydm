// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! What the user apps say, the same on every desktop: headlines, states, times. Every string goes
//! through the catalog in `crate::i18n` (English text is the key).

use crate::i18n::{tr, trf, trn};
use chrono::{DateTime, Utc};
use mdm_core::admin_access::{GrantState, RemovedReason};
use mdm_core::app_control::{BlockedItem, BlockedList, RequestState, RequestStatus};
use mdm_core::local::{
    setting_title, AdminAccess, Compliance, InstallPhase, SettingStatus, Status, StoreApp,
    StoreRestart, StoreState,
};
use mdm_core::policy::SettingState;

/// Overall look of the status, which picks the icon colour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Good,
    Attention,
    Busy,
    Off,
}

/// One-line summary for the tooltip and the top of the menu.
pub fn headline(s: Option<&Status>) -> (String, Tone) {
    let Some(s) = s else {
        return (tr("The MyDM agent isn't running"), Tone::Off);
    };
    if !s.enrolled {
        return (tr("This device isn't enrolled"), Tone::Off);
    }
    if s.syncing {
        return (tr("Syncing with your organization…"), Tone::Busy);
    }
    if s.reenrollment_needed.is_some() {
        return (tr("Re-enrollment needed"), Tone::Attention);
    }
    if s.no_contact_since.is_some() {
        return (tr("No contact for a long time"), Tone::Attention);
    }
    match s.compliance {
        Compliance::Compliant => (
            tr("This device meets your organization's policy"),
            Tone::Good,
        ),
        Compliance::NonCompliant => {
            let n = s
                .settings
                .iter()
                .filter(|x| needs_attention(x.state))
                .count();
            let what = if n >= 1 {
                trn(
                    n as i64,
                    "{n} setting needs attention",
                    "{n} settings need attention",
                    &[],
                )
            } else {
                tr("Some settings need attention")
            };
            (what, Tone::Attention)
        }
        Compliance::Pending => (tr("Checking this device's settings"), Tone::Busy),
        Compliance::NotEnrolled => (tr("This device isn't enrolled"), Tone::Off),
        Compliance::Unknown => (tr("Status unknown"), Tone::Off),
    }
}

pub fn needs_attention(s: SettingState) -> bool {
    matches!(s, SettingState::Failed | SettingState::NotAllowed)
}

/// Who a message from IT comes from (contract §60): the helpdesk's name when the policy names
/// one, else the IT department.
pub fn message_from(helpdesk: Option<&str>) -> String {
    match helpdesk.map(str::trim).filter(|n| !n.is_empty()) {
        Some(name) => trf("From {name}", &[("name", &name)]),
        None => tr("From your IT department"),
    }
}

/// What "Re-enrollment needed" means for the person using the device.
pub fn reenroll_body() -> String {
    tr("This device was out of contact for too long to reconnect by itself. Your settings stay in force. Ask your IT department to enroll it again.")
}

/// What "No contact for a long time" means for the person, when that is what to tell them: a
/// device that must be enrolled again says so instead.
pub fn no_contact_body(s: &Status) -> Option<String> {
    let since = s
        .no_contact_since
        .filter(|_| s.reenrollment_needed.is_none())?;
    let date = since
        .with_timezone(&chrono::Local)
        .format("%Y-%m-%d")
        .to_string();
    Some(trf(
        "This device has not reached your organization since {date}. Connect it to the internet, or ask your IT department. Your settings stay in force.",
        &[("date", &date)],
    ))
}

/// "Last sync: 3 minutes ago", or the failure when the last round failed.
pub fn sync_line(s: &Status, now: DateTime<Utc>) -> String {
    let when = match s.last_sync {
        Some(t) => ago(t, now),
        None => tr("never"),
    };
    // Out of contact for too long is said in its own words, not as a server that can't be reached.
    if s.last_error.is_some() && s.reenrollment_needed.is_none() {
        trf(
            "Can't reach the server (last sync {when}); settings stay enforced",
            &[("when", &when)],
        )
    } else {
        trf("Last sync {when}", &[("when", &when)])
    }
}

pub fn ago(t: DateTime<Utc>, now: DateTime<Utc>) -> String {
    let secs = (now - t).num_seconds().max(0);
    match secs {
        0..=44 => tr("just now"),
        45..=5399 => trn((secs + 30) / 60, "{n} minute ago", "{n} minutes ago", &[]),
        5400..=129_599 => trn((secs + 1800) / 3600, "{n} hour ago", "{n} hours ago", &[]),
        _ => trn((secs + 43_200) / 86_400, "{n} day ago", "{n} days ago", &[]),
    }
}

pub fn state_label(s: SettingState) -> String {
    match s {
        SettingState::Compliant | SettingState::Applied => tr("OK"),
        SettingState::Pending => tr("Pending"),
        SettingState::Failed => tr("Needs attention"),
        SettingState::Unsupported => tr("Not used on this device"),
        SettingState::NotAllowed => tr("Not allowed"),
        SettingState::Unknown => tr("Unknown"),
    }
}

/// A setting type's plain-language name (`mdm_core::local::setting_title`) in the user's language.
pub fn setting_name(setting_type: &str) -> String {
    tr(&setting_title(setting_type))
}

/// Status mark for menus that can't show icons per item.
pub fn state_mark(s: SettingState) -> &'static str {
    match s {
        SettingState::Compliant | SettingState::Applied => "✓",
        SettingState::Failed | SettingState::NotAllowed => "⚠",
        SettingState::Pending => "…",
        _ => "–",
    }
}

/// A setting's name in a list: "Firewall", or with what it is about when known
/// ("Managed apps (7-Zip)"). The setting's id stands in where the agent gives no name and there
/// are several of the type, and tells two of the same name apart.
pub fn setting_label(s: &SettingStatus, all: &[SettingStatus]) -> String {
    let title = setting_name(&s.setting_type);
    let of_type = || all.iter().filter(|o| o.setting_type == s.setting_type);
    match s.name.as_deref() {
        Some(n) if of_type().filter(|o| o.name.as_deref() == Some(n)).count() > 1 => {
            format!("{title} ({n}, {})", s.id)
        }
        Some(n) => format!("{title} ({n})"),
        None if s.id != "default" && of_type().count() > 1 => format!("{title} ({})", s.id),
        None => title,
    }
}

/// "Firewall: OK", with the setting's name as [`setting_label`] gives it.
pub fn setting_line(s: &SettingStatus, all: &[SettingStatus]) -> String {
    format!("{}: {}", setting_label(s, all), state_label(s.state))
}

/// Settings sorted for display: the ones needing attention first, then by name.
/// The agent's own settings (schedule, these apps) are left out unless they need attention.
pub fn sorted(settings: &[SettingStatus]) -> Vec<&SettingStatus> {
    let mut v: Vec<&SettingStatus> = settings
        .iter()
        .filter(|s| !s.setting_type.starts_with("mdm.agent_") || needs_attention(s.state))
        .collect();
    v.sort_by_key(|s| {
        (
            !needs_attention(s.state),
            s.state == SettingState::Unsupported,
            setting_name(&s.setting_type),
            s.name.as_deref().unwrap_or(&s.id).to_lowercase(),
            s.id.clone(),
        )
    });
    v
}

/// The whole status as text, for the details dialog and `mydm-tray --print`.
pub fn details(s: Option<&Status>, now: DateTime<Utc>) -> String {
    let (head, _) = headline(s);
    let mut out = format!("{head}\n");
    let Some(s) = s else {
        out.push_str(&format!(
            "\n{}\n",
            tr("Start the MyDM Agent service, or contact your IT support.")
        ));
        return out;
    };
    if !s.enrolled {
        return out;
    }
    if s.reenrollment_needed.is_some() {
        out.push_str(&format!("{}\n", reenroll_body()));
    }
    if let Some(b) = no_contact_body(s) {
        out.push_str(&format!("{b}\n"));
    }
    out.push_str(&format!("{}\n", sync_line(s, now)));
    if let Some(e) = &s.last_error {
        out.push_str(&format!(
            "{}\n",
            trf("Last error: {error}", &[("error", e)])
        ));
    }
    out.push('\n');
    if let Some(srv) = &s.server {
        out.push_str(&format!(
            "{}\n",
            trf("Managed by: {server}", &[("server", srv)])
        ));
    }
    if let Some(d) = &s.device_id {
        out.push_str(&format!("{}\n", trf("Device ID: {id}", &[("id", d)])));
    }
    if let Some(r) = &s.policy_revision {
        out.push_str(&format!(
            "{}\n",
            trf("Policy revision: {revision}", &[("revision", r)])
        ));
    }
    out.push_str(&format!(
        "{}\n",
        trf("Agent version: {version}", &[("version", &s.agent_version)])
    ));
    if !s.settings.is_empty() {
        out.push_str(&format!("\n{}\n", tr("Settings:")));
        for x in sorted(&s.settings) {
            out.push_str(&format!(
                "  {} {}",
                state_mark(x.state),
                setting_line(x, &s.settings)
            ));
            if needs_attention(x.state) {
                if let Some(d) = &x.detail {
                    out.push_str(&format!(" ({})", d.chars().take(160).collect::<String>()));
                }
            }
            out.push('\n');
        }
    }
    out.push_str(&store_text(s));
    if let Some(h) = &s.helpdesk {
        out.push_str(&format!(
            "\n{}:\n",
            h.name.clone().unwrap_or_else(|| tr("IT support"))
        ));
        for (k, v) in [
            (tr("Phone"), &h.phone),
            (tr("Email"), &h.email),
            (tr("Website"), &h.website),
            (tr("Hours"), &h.hours),
        ] {
            if let Some(v) = v {
                out.push_str(&format!("  {k}: {v}\n"));
            }
        }
    } else if let Some(c) = &s.ui.support_contact {
        out.push_str(&format!(
            "\n{}\n",
            trf("IT support: {contact}", &[("contact", c)])
        ));
    }
    out
}

// ---- Temporary admin rights (docs/contracts/v1.md §18) ----

/// "30 minutes", "1 hour", "1 h 30 min", "24 hours".
/// What the network troubleshooter found, for the notification after **Troubleshoot
/// connection…** (docs/design/network-troubleshooter.md).
pub fn network_check_result(r: &mdm_core::netcheck::Report) -> (String, bool) {
    if r.recovered_by.is_some() {
        let left_out = r.steps.iter().any(|s| s.ran && !s.settings.is_empty());
        let body = if left_out {
            tr("MyDM answers again. Some of MyDM's network settings are left out for a while and come back by themselves.")
        } else {
            tr("MyDM answers again.")
        };
        return (body, false);
    }
    let failed = r
        .checks
        .iter()
        .any(|c| c.outcome == mdm_core::netcheck::Outcome::Failed);
    if !failed && r.steps.is_empty() {
        return (tr("MyDM answers. Nothing needed fixing."), false);
    }
    (
        tr("MyDM still doesn't answer. Your helpdesk can see what was checked once the device is back in touch."),
        true,
    )
}

pub fn minutes_label(m: u32) -> String {
    match (m / 60, m % 60) {
        (0, m) => trn(m.into(), "{n} minute", "{n} minutes", &[]),
        (h, 0) => trn(h.into(), "{n} hour", "{n} hours", &[]),
        (h, m) => trf("{h} h {m} min", &[("h", &h), ("m", &m)]),
    }
}

/// Durations offered in the request dialog: common steps up to the policy's longest, plus the
/// default.
pub fn admin_durations(a: &AdminAccess) -> Vec<u32> {
    let max = a.max_minutes.max(5);
    let mut v: Vec<u32> = [15, 30, 60, 120, 240, 480, 1440]
        .into_iter()
        .filter(|m| *m <= max)
        .collect();
    for extra in [a.default_minutes, max] {
        if extra >= 5 && extra <= max && !v.contains(&extra) {
            v.push(extra);
        }
    }
    v.sort_unstable();
    v
}

/// One duration as the dialog lists it.
pub fn duration_choice(a: &AdminAccess, m: u32) -> String {
    if a.auto_approve && m <= a.auto_approve_max_minutes {
        trf(
            "{duration} (granted at once)",
            &[("duration", &minutes_label(m))],
        )
    } else {
        minutes_label(m)
    }
}

fn local_time(t: DateTime<Utc>) -> String {
    t.with_timezone(&chrono::Local).format("%H:%M").to_string()
}

/// The menu's status line for the user's request, if there is one to show.
pub fn admin_line(a: &AdminAccess) -> Option<String> {
    let c = a.current.as_ref()?;
    Some(match c.state {
        GrantState::Requested => match c.request_expires_at {
            Some(x) => trf(
                "Admin rights requested ({duration}), waiting for IT until {time}",
                &[
                    ("duration", &minutes_label(c.minutes)),
                    ("time", &local_time(x)),
                ],
            ),
            None => trf(
                "Admin rights requested ({duration}), waiting for IT",
                &[("duration", &minutes_label(c.minutes))],
            ),
        },
        GrantState::Granted => match c.expires_at {
            Some(x) => trf(
                "You have admin rights until {time}",
                &[("time", &local_time(x))],
            ),
            None => tr("You have admin rights"),
        },
        _ => return None,
    })
}

/// A notification when the user's request changed state between two looks.
pub fn admin_change(
    before: Option<&AdminAccess>,
    now: &AdminAccess,
) -> Option<(String, String, bool)> {
    let c = now.current.as_ref()?;
    let was = before
        .and_then(|b| b.current.as_ref())
        .filter(|b| b.request_id == c.request_id)
        .map(|b| b.state);
    if was == Some(c.state) {
        return None;
    }
    let windows = cfg!(windows);
    Some(match c.state {
        GrantState::Granted => (
            tr("Admin rights granted"),
            {
                let time = c.expires_at.map(local_time).unwrap_or_default();
                if windows {
                    trf("You have admin rights until {time}. Use Run as administrator and enter your own password, or sign out and in again.", &[("time", &time)])
                } else {
                    trf("You have admin rights until {time}. sudo works now.", &[("time", &time)])
                }
            },
            false,
        ),
        GrantState::Denied => (
            tr("Admin rights request declined"),
            c.detail
                .clone()
                .unwrap_or_else(|| tr("Your IT department declined the request.")),
            true,
        ),
        GrantState::Removed => (
            tr("Admin rights ended"),
            match c.removed_reason {
                Some(RemovedReason::Revoked) => tr("Your IT department ended your admin rights."),
                Some(RemovedReason::Policy) => tr("Temporary admin rights are no longer allowed on this device."),
                Some(RemovedReason::Ended) => tr("You gave your admin rights back."),
                _ => tr("Your temporary admin rights have ended. Programs you started as administrator keep running until you close them."),
            },
            false,
        ),
        GrantState::Failed => (
            tr("Admin rights not granted"),
            c.detail.clone().unwrap_or_else(|| tr("The agent couldn't grant them.")),
            true,
        ),
        GrantState::Expired => (
            tr("Admin rights request expired"),
            tr("Nobody answered before the request expired. You can ask again."),
            false,
        ),
        GrantState::Requested if was.is_none() && before.is_some() => (
            tr("Admin rights requested"),
            tr("Your IT department has been asked. You'll get a notification when they answer."),
            false,
        ),
        _ => return None,
    })
}

// ---- App control: blocked apps (PLAN.md, "Application allow and block lists") ----

/// A duration a user may ask for, in days where it is whole days.
pub fn long_duration_label(m: u32) -> String {
    if m >= 1440 && m.is_multiple_of(1440) {
        trn((m / 1440).into(), "{n} day", "{n} days", &[])
    } else {
        minutes_label(m)
    }
}

/// What the removal request dialog says above the reason, with the admin's instructions.
pub fn removal_prompt(instructions: Option<&str>) -> String {
    let mut p = tr("Ask your IT department to take this device out of management. You get a notification when they answer.");
    if let Some(i) = instructions.map(str::trim).filter(|i| !i.is_empty()) {
        p.push_str("\n\n");
        p.push_str(i);
    }
    p.push_str("\n\n");
    p.push_str(&tr("Why should this device be removed?"));
    p
}

/// When the device leaves management, e.g. `5 minutes`; never less than one minute.
pub fn leaving_label(secs: u64) -> String {
    minutes_label(secs.div_ceil(60).clamp(1, 60) as u32)
}

/// Why the program was stopped, as one sentence.
pub fn blocked_reason(b: &BlockedItem) -> String {
    if b.reason == "blocked" {
        trf(
            "{name} is blocked by your organization.",
            &[("name", &b.name)],
        )
    } else {
        trf(
            "{name} isn't on your organization's list of allowed apps.",
            &[("name", &b.name)],
        )
    }
}

/// A request's state as a short phrase, if there is a request.
pub fn request_state(r: &RequestStatus) -> String {
    match r.state {
        RequestState::Pending => tr("Waiting for IT"),
        RequestState::Approved => match r.until {
            Some(t) => trf("Allowed until {time}", &[("time", &local_day_time(t))]),
            None => tr("Allowed"),
        },
        RequestState::Denied => tr("Not approved"),
        RequestState::Expired => tr("Request expired"),
        RequestState::Unknown => tr("Request not sent"),
    }
}

fn local_day_time(t: DateTime<Utc>) -> String {
    t.with_timezone(&chrono::Local)
        .format("%d %b %H:%M")
        .to_string()
}

/// One menu line in the tray's Blocked apps list.
pub fn blocked_line(b: &BlockedItem) -> String {
    let time = local_time(b.at);
    match &b.request {
        Some(r) => format!("{}  {}  ({})", b.name, time, request_state(r)),
        None => format!("{}  {}", b.name, time),
    }
}

/// Whether the user can ask for this block to be allowed now.
pub fn can_request(list: &BlockedList, b: &BlockedItem) -> bool {
    list.can_request
        && !matches!(
            b.request.as_ref().map(|r| r.state),
            Some(RequestState::Pending) | Some(RequestState::Approved)
        )
}

/// The notification for a new block.
pub fn blocked_notification(list: &BlockedList, b: &BlockedItem) -> (String, String) {
    let mut body = blocked_reason(b);
    if let Some(m) = list.message.as_deref().filter(|m| !m.trim().is_empty()) {
        body.push(' ');
        body.push_str(m.trim());
    }
    if list.can_request {
        body.push(' ');
        body.push_str(&tr(
            "You can request approval from the tray's Blocked apps menu.",
        ));
    }
    let title = if b.kind.as_deref() == Some("usb") {
        tr("USB device blocked")
    } else {
        tr("App blocked")
    };
    (title, body)
}

/// A notification when a request for a blocked app was answered.
pub fn request_change(
    name: &str,
    before: Option<&RequestStatus>,
    now: &RequestStatus,
) -> Option<(String, String, bool)> {
    if before.map(|b| b.state) == Some(now.state) {
        return None;
    }
    Some(match now.state {
        RequestState::Approved => (
            tr("App allowed"),
            match now.until {
                Some(t) => trf(
                    "You can use {name} until {time}.",
                    &[("name", &name), ("time", &local_day_time(t))],
                ),
                None => trf("You can use {name} now.", &[("name", &name)]),
            },
            false,
        ),
        RequestState::Denied => (
            tr("Request not approved"),
            now.message
                .clone()
                .filter(|m| !m.trim().is_empty())
                .unwrap_or_else(|| {
                    trf(
                        "Your IT department didn't approve {name}.",
                        &[("name", &name)],
                    )
                }),
            true,
        ),
        RequestState::Expired => (
            tr("Request expired"),
            trf(
                "Nobody answered your request for {name} in time. You can ask again.",
                &[("name", &name)],
            ),
            false,
        ),
        _ => return None,
    })
}

/// An app store entry as one menu line, e.g. "7-Zip 24.08: Install".
pub fn store_line(a: &StoreApp) -> String {
    let name = match &a.version {
        Some(v) => format!("{} {v}", a.name),
        None => a.name.clone(),
    };
    let what = match a.state {
        _ if a.restart.is_some() => restart_state(a),
        StoreState::Available => tr("Install"),
        StoreState::Installed => tr("Installed"),
        StoreState::UpdateAvailable => tr("Update"),
        StoreState::Installing => match a.progress.as_ref().and_then(|p| p.percent()) {
            Some(p) if p < 100 => trf("Installing… {percent} %", &[("percent", &p)]),
            _ => tr("Installing…"),
        },
        StoreState::Failed => tr("Didn't install, try again"),
        StoreState::Unknown => tr("Not available"),
    };
    format!("{name}: {what}")
}

/// What the App Store calls a driver, firmware or Windows update (`kind`); `None` for apps.
pub fn update_kind(kind: Option<&str>) -> Option<String> {
    match kind {
        Some("driver") => Some(tr("Driver update")),
        Some("firmware") => Some(tr("Firmware update")),
        Some("windows_update") => Some(tr("Windows update")),
        _ => None,
    }
}

/// A category of the App Store as shown: MyDM's own one is translated, an admin's isn't.
pub fn category(name: &str) -> String {
    if name == mdm_core::store::WINDOWS_UPDATES {
        return tr("Windows updates");
    }
    name.to_string()
}

/// Why an app didn't install: the common reasons in the user's language with what the installer
/// printed, any other as the agent gives it.
pub fn failure(detail: &str) -> String {
    let Some(r) = mdm_core::store_failure::reason(detail) else {
        return mdm_core::store_failure::tidy(detail)
            .unwrap_or("?")
            .to_string();
    };
    let vars: Vec<(&str, &dyn std::fmt::Display)> = r
        .values
        .iter()
        .map(|(k, v)| (k.as_str(), v as &dyn std::fmt::Display))
        .collect();
    let said = trf(&r.text, &vars);
    match &r.more {
        Some(m) => format!("{said}: {m}"),
        None => said,
    }
}

/// The line for an app that didn't install, in the store's list and its history.
pub fn failed(detail: Option<&str>) -> String {
    trf(
        "Failed: {reason}",
        &[("reason", &failure(detail.unwrap_or_default()))],
    )
}

/// What the store's list says about an app that didn't install.
pub fn store_failed(a: &StoreApp) -> String {
    let said = failed(a.detail.as_deref());
    match a.retry_waits {
        true => format!("{said} · {}", tr("Waiting to try again")),
        false => said,
    }
}

/// What the App Store's history says about a change, without its versions.
pub fn history_action(e: &mdm_core::store::HistoryEntry) -> String {
    use mdm_core::store::HistoryAction;
    match e.action {
        HistoryAction::Installed => tr("Installed"),
        HistoryAction::Updated => tr("Updated"),
        HistoryAction::Removed => tr("Removed"),
        HistoryAction::Failed => failed(e.detail.as_deref()),
        HistoryAction::Unknown => String::new(),
    }
}

/// The versions of a change: "24.08 → 24.09" for an update, else the one it is about.
pub fn history_version(e: &mdm_core::store::HistoryEntry) -> String {
    let v = e.version.as_deref().unwrap_or_default();
    match (&e.from_version, e.action) {
        (Some(from), mdm_core::store::HistoryAction::Updated) if !v.is_empty() => {
            format!("{from} → {v}")
        }
        _ => v.to_string(),
    }
}

/// When a change happened, in the computer's time zone: "2026-12-25 08:15".
pub fn history_time(t: DateTime<Utc>) -> String {
    t.with_timezone(&chrono::Local)
        .format("%Y-%m-%d %H:%M")
        .to_string()
}

/// What a store app that waits for a restart says.
pub fn restart_state(a: &StoreApp) -> String {
    match a.restart {
        Some(StoreRestart::Finish) => tr("Restart to finish"),
        _ => tr("Restart to continue"),
    }
}

/// The question before **Restart now** in the store: title and text.
pub fn restart_question(others: bool) -> (String, String) {
    let body = if others {
        tr("Somebody else is signed in too and would lose unsaved work. Restart anyway?")
    } else {
        tr("Save your work first. The installation goes on after the restart.")
    };
    (tr("Restart the computer now?"), body)
}

/// The notification when an app starts to wait for a restart: title and text.
pub fn restart_notice(a: &StoreApp) -> (String, String) {
    (
        trf("{name} needs a restart", &[("name", &a.name)]),
        tr("Restart the computer when it suits you, or choose Restart now in the App Store. The installation goes on after the restart."),
    )
}

/// A size the way GLib's `g_format_size` writes it (decimal units, one decimal place): "45.2 MB".
/// Windows passes its own formatter (`StrFormatByteSizeEx`) to [`install_progress`] instead.
pub fn format_size(bytes: u64) -> String {
    if bytes < 1000 {
        return trn(bytes as i64, "{n} byte", "{n} bytes", &[]);
    }
    let units = ["kB", "MB", "GB", "TB"];
    let mut v = bytes as f64 / 1000.0;
    let mut i = 0;
    while v >= 1000.0 && i < units.len() - 1 {
        v /= 1000.0;
        i += 1;
    }
    format!("{v:.1} {}", units[i])
}

/// A store install as a progress notification (PLAN.md, "Progress and notifications on devices"):
/// title, what is happening now ("Downloading: 45.2 MB of 120.0 MB"), and the percent for the bar
/// (`None` = indeterminate: waiting, or the size isn't known, or an older agent that sends no
/// progress).
pub fn install_progress(
    a: &StoreApp,
    size: &dyn Fn(u64) -> String,
) -> (String, String, Option<u8>) {
    let name = match &a.version {
        Some(v) => format!("{} {v}", a.name),
        None => a.name.clone(),
    };
    let title = trf("Installing {name}", &[("name", &name)]);
    let Some(p) = a.progress.as_ref() else {
        return (title, tr("Getting ready"), None);
    };
    let line = match p.phase {
        InstallPhase::Queued => tr("Waiting to start"),
        InstallPhase::Downloading => match p.total_bytes {
            Some(t) => trf(
                "Downloading: {done} of {total}",
                &[("done", &size(p.done_bytes)), ("total", &size(t))],
            ),
            None => trf("Downloading: {done}", &[("done", &size(p.done_bytes))]),
        },
        InstallPhase::Verifying => tr("Checking the download"),
        InstallPhase::Installing => tr("Running the installer"),
        InstallPhase::Unknown => tr("Getting ready"),
    };
    let pct = match p.phase {
        InstallPhase::Downloading => p.percent(),
        _ => None,
    };
    (title, line, pct)
}

/// Whether choosing the entry asks for an install.
pub fn store_can_install(a: &StoreApp) -> bool {
    // What the organization installs by itself, nobody has to ask for.
    !a.required
        && matches!(
            a.state,
            StoreState::Available | StoreState::UpdateAvailable | StoreState::Failed
        )
}

/// The app store in the details text.
fn store_text(s: &Status) -> String {
    let mut out = String::new();
    if !s.apps.is_empty() {
        out.push_str(&format!("\n{}\n", tr("App store:")));
        for a in &s.apps {
            out.push_str(&format!("  {}\n", store_line(a)));
        }
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use chrono::Duration;

    /// Tests that switch the language hold this, so they don't see each other's choice.
    pub(crate) static LANG_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn english() -> std::sync::MutexGuard<'static, ()> {
        let g = LANG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        crate::i18n::set_language("en");
        g
    }

    #[test]
    fn times_read_naturally() {
        let _g = english();
        let now = Utc::now();
        assert_eq!(ago(now - Duration::seconds(10), now), "just now");
        assert_eq!(ago(now - Duration::seconds(50), now), "1 minute ago");
        assert_eq!(ago(now - Duration::minutes(3), now), "3 minutes ago");
        assert_eq!(ago(now - Duration::hours(2), now), "2 hours ago");
        assert_eq!(ago(now - Duration::days(3), now), "3 days ago");
    }

    #[test]
    fn settings_carry_the_apps_name() {
        let _g = english();
        let s = |id: &str, name: Option<&str>| SettingStatus {
            setting_type: "desktop.applications@1".into(),
            id: id.into(),
            state: SettingState::Compliant,
            detail: None,
            name: name.map(Into::into),
            app: None,
        };
        let all = [
            s("app-z", Some("ArtCraft Paint")),
            s("app-7zip-7zip", Some("7-Zip")),
            s("app-old", None),
            s("app-a", Some("Twin")),
            s("app-b", Some("Twin")),
        ];
        let shown: Vec<String> = sorted(&all)
            .into_iter()
            .map(|x| setting_label(x, &all))
            .collect();
        assert_eq!(
            shown,
            [
                "Managed apps (7-Zip)",
                "Managed apps (app-old)",
                "Managed apps (ArtCraft Paint)",
                "Managed apps (Twin, app-a)",
                "Managed apps (Twin, app-b)",
            ]
        );
        // One setting of its type: its app's name still shows, an id never does.
        assert_eq!(setting_label(&all[1], &all[1..2]), "Managed apps (7-Zip)");
        assert_eq!(setting_label(&all[2], &all[2..3]), "Managed apps");
        assert_eq!(setting_line(&all[1], &all), "Managed apps (7-Zip): OK");
    }

    #[test]
    fn headline_counts_problems() {
        let _g = english();
        let mut s = Status {
            enrolled: true,
            compliance: Compliance::NonCompliant,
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
        assert_eq!(
            headline(Some(&s)),
            ("1 setting needs attention".into(), Tone::Attention)
        );
        assert!(details(Some(&s), Utc::now()).contains("Firewall: Needs attention (nft missing)"));
        assert_eq!(headline(None).1, Tone::Off);
    }

    #[test]
    fn says_when_the_device_must_be_enrolled_again() {
        let _g = english();
        let now = Utc::now();
        let mut s = Status {
            enrolled: true,
            compliance: Compliance::Compliant,
            last_sync: Some(now - Duration::days(400)),
            last_error: Some("re-enrollment needed".into()),
            reenrollment_needed: Some(now),
            ..Default::default()
        };
        assert_eq!(
            headline(Some(&s)),
            ("Re-enrollment needed".into(), Tone::Attention)
        );
        assert_eq!(sync_line(&s, now), "Last sync 400 days ago");
        assert!(details(Some(&s), now).contains("enroll it again"));
        let tab = format!("{:?}", crate::info::build(Some(&s), None, now).tabs[0]);
        assert!(tab.contains("enroll it again"), "{tab}");
        // An older agent leaves the field out: the status reads as before.
        s.reenrollment_needed = None;
        assert_eq!(headline(Some(&s)).1, Tone::Good);
        assert!(sync_line(&s, now).starts_with("Can't reach the server"));
    }

    #[test]
    fn says_since_when_there_was_no_contact() {
        let _g = english();
        let now = Utc::now();
        let mut s = Status {
            enrolled: true,
            compliance: Compliance::Compliant,
            no_contact_since: DateTime::from_timestamp(1_790_000_000, 0),
            ..Default::default()
        };
        assert_eq!(
            headline(Some(&s)),
            ("No contact for a long time".into(), Tone::Attention)
        );
        assert!(details(Some(&s), now).contains("since 2026-09-2"));
        let tab = format!("{:?}", crate::info::build(Some(&s), None, now).tabs[0]);
        assert!(tab.contains("since 2026-09-2"), "{tab}");
        // Having to enroll again says more.
        s.reenrollment_needed = Some(now);
        assert_eq!(no_contact_body(&s), None);
        assert_eq!(headline(Some(&s)).0, "Re-enrollment needed");
    }

    #[test]
    fn admin_texts() {
        let _g = english();
        assert_eq!(minutes_label(45), "45 minutes");
        assert_eq!(minutes_label(60), "1 hour");
        assert_eq!(minutes_label(90), "1 h 30 min");
        assert_eq!(minutes_label(1440), "24 hours");
        let a = AdminAccess {
            available: true,
            default_minutes: 45,
            max_minutes: 120,
            auto_approve: true,
            auto_approve_max_minutes: 30,
            ..Default::default()
        };
        assert_eq!(admin_durations(&a), vec![15, 30, 45, 60, 120]);
        assert_eq!(duration_choice(&a, 30), "30 minutes (granted at once)");
        assert_eq!(duration_choice(&a, 60), "1 hour");
        assert!(admin_line(&a).is_none());
    }

    #[test]
    fn history_lines() {
        let _g = english();
        let e = |v: serde_json::Value| -> mdm_core::store::HistoryEntry {
            let mut all =
                serde_json::json!({"at": "2026-12-25T08:15:00Z", "id": "7zip", "name": "7-Zip"});
            all.as_object_mut()
                .unwrap()
                .extend(v.as_object().unwrap().clone());
            serde_json::from_value(all).unwrap()
        };
        let up = e(
            serde_json::json!({"action": "updated", "version": "24.09", "from_version": "24.08"}),
        );
        assert_eq!(history_action(&up), "Updated");
        assert_eq!(history_version(&up), "24.08 → 24.09");
        let bad = e(
            serde_json::json!({"action": "failed", "version": "24.09", "from_version": "24.08", "detail": "disk full"}),
        );
        assert_eq!(history_action(&bad), "Failed: disk full");
        assert_eq!(history_version(&bad), "24.09");
    }

    #[test]
    fn failures_in_the_users_language() {
        let _g = english();
        assert_eq!(
            failed(Some("installer exited 1603:")),
            "Failed: the installer ended with error 1603"
        );
        assert_eq!(failed(Some("disk full: ")), "Failed: disk full");
        assert_eq!(failed(None), "Failed: ?");
        let waits = StoreApp {
            state: StoreState::Failed,
            detail: Some("installer exited 1603".into()),
            retry_waits: true,
            ..Default::default()
        };
        assert_eq!(
            store_failed(&waits),
            "Failed: the installer ended with error 1603 · Waiting to try again"
        );
        crate::i18n::set_language("de");
        assert_eq!(
            failed(Some("installer exited 1: no such option")),
            "Fehlgeschlagen: das Installationsprogramm endete mit Fehler 1: no such option"
        );
        crate::i18n::set_language("en");
    }

    #[test]
    fn store_lines() {
        let _g = english();
        let mut a = StoreApp {
            id: "7zip".into(),
            name: "7-Zip".into(),
            version: Some("24.08".into()),
            installed_version: None,
            state: StoreState::Available,
            detail: None,
            progress: None,
            kind: None,
            ..Default::default()
        };
        assert_eq!(store_line(&a), "7-Zip 24.08: Install");
        assert!(store_can_install(&a));
        a.state = StoreState::Installing;
        assert_eq!(store_line(&a), "7-Zip 24.08: Installing…");
        a.restart = Some(StoreRestart::Finish);
        assert_eq!(store_line(&a), "7-Zip 24.08: Restart to finish");
        assert!(!store_can_install(&a));
        a.restart = None;
        assert!(!store_can_install(&a));
        assert_eq!(
            install_progress(&a, &format_size),
            (
                "Installing 7-Zip 24.08".into(),
                "Getting ready".into(),
                None
            )
        );
        a.progress = Some(mdm_core::local::InstallProgress {
            phase: InstallPhase::Downloading,
            done_bytes: 45_200_000,
            total_bytes: Some(120_000_000),
        });
        assert_eq!(store_line(&a), "7-Zip 24.08: Installing… 37 %");
        assert_eq!(
            install_progress(&a, &format_size),
            (
                "Installing 7-Zip 24.08".into(),
                "Downloading: 45.2 MB of 120.0 MB".into(),
                Some(37)
            )
        );
        a.progress.as_mut().unwrap().phase = InstallPhase::Installing;
        assert_eq!(
            install_progress(&a, &format_size).1,
            "Running the installer"
        );
        assert_eq!(format_size(999), "999 bytes");
        assert_eq!(format_size(1_500), "1.5 kB");
    }
}
