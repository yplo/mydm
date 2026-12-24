// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Messages from IT for the people at this device, shown as native notifications by the tray
//! (contract §60, docs/design/progress-and-notifications-on-devices.md "Build spec: messages to
//! device users in native notifications").
//!
//! The `message` command and the password reset notice (§40) are written to `messages.json`. The
//! tray of each signed-in person reads the ones meant for it from `Status::messages`, shows each
//! once and answers `message_shown`. When no tray asked for its status within [`TRAY_GRACE`], or
//! no tray showed a message within it, the agent delivers it itself once ([`fallback`]): on Linux
//! a notification on each desktop's session bus, then `wall` and the console; on Windows
//! `msg.exe`. Message bodies are never logged.

use chrono::{DateTime, Duration, Utc};
use mdm_core::local::UserMessage;
use mdm_core::policy::CommandStatus;
use mdm_core::Platform;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Instant;

use crate::sys::Sys;

const FILE: &str = "messages.json";
/// How long a tray may be silent, or a message unshown, before the agent delivers it itself.
pub const TRAY_GRACE: std::time::Duration = std::time::Duration::from_secs(60);
/// How long a message is kept for a tray that starts later.
const KEEP_HOURS: i64 = 24;
/// The most messages kept; the oldest go first.
const KEEP_MAX: usize = 20;
/// Longest title and body the tray gets (the command's own limits are the same).
const TITLE_MAX: usize = 200;
const BODY_MAX: usize = 2000;

/// One message as the agent keeps it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Stored {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub body: String,
    pub at: DateTime<Utc>,
    /// Only for this OS account (the password reset notice); none: for everyone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    /// Callers (`uid:<n>`, `session:<n>`) whose tray showed it.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub shown_by: BTreeSet<String>,
    /// The agent delivered it itself; trays don't show it any more.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub fallback: bool,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Book {
    #[serde(default)]
    messages: Vec<Stored>,
}

/// One writer at a time: the service answers trays on several tasks.
static LOCK: Mutex<()> = Mutex::new(());
/// Trays that asked for their status lately, by caller (in memory: a restart forgets them, and
/// they come back within seconds).
static TRAYS: Mutex<BTreeMap<String, Instant>> = Mutex::new(BTreeMap::new());

fn path(dir: &Path) -> PathBuf {
    dir.join(FILE)
}

fn load(dir: &Path) -> Book {
    std::fs::read(path(dir))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save(dir: &Path, b: &Book) {
    if let Ok(data) = serde_json::to_vec(b) {
        if let Err(e) = crate::state::write_private(&path(dir), &data) {
            tracing::warn!(error = %format!("{e:#}"), "saving the messages for the tray");
        }
    }
}

fn clip(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control() || *c == '\n')
        .take(max)
        .collect()
}

/// Keep the newest [`KEEP_MAX`] of the last [`KEEP_HOURS`].
fn prune(b: &mut Book, now: DateTime<Utc>) {
    b.messages
        .retain(|m| now - m.at < Duration::hours(KEEP_HOURS) && m.at <= now + Duration::hours(1));
    b.messages.sort_by_key(|m| m.at);
    let over = b.messages.len().saturating_sub(KEEP_MAX);
    b.messages.drain(..over);
}

/// A tray (a client that shows messages) asked for its status.
pub fn tray_seen(caller: &str) {
    TRAYS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(caller.to_string(), Instant::now());
}

/// Trays that asked within [`TRAY_GRACE`].
pub fn trays_alive() -> usize {
    let mut t = TRAYS.lock().unwrap_or_else(|e| e.into_inner());
    t.retain(|_, at| at.elapsed() < TRAY_GRACE * 2);
    t.values().filter(|at| at.elapsed() < TRAY_GRACE).count()
}

/// Keep a message for the trays. Same id again: replaced, and shown again.
pub fn post(
    dir: &Path,
    id: &str,
    title: &str,
    body: &str,
    account: Option<&str>,
    now: DateTime<Utc>,
) {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut b = load(dir);
    b.messages.retain(|m| m.id != id);
    b.messages.push(Stored {
        id: clip(id, 100),
        title: clip(title, TITLE_MAX),
        body: clip(body, BODY_MAX),
        at: now,
        account: account.map(str::to_string),
        shown_by: BTreeSet::new(),
        fallback: false,
    });
    prune(&mut b, now);
    save(dir, &b);
}

/// Whether a message waits for an account (so the caller's account must be named).
pub fn any_for_an_account(dir: &Path) -> bool {
    load(dir)
        .messages
        .iter()
        .any(|m| m.account.is_some() && !m.fallback)
}

/// What `caller`'s tray should show: messages for everyone and for `account` (the caller's own,
/// from the connection), not delivered otherwise and not shown to this caller yet.
pub fn pending_for(dir: &Path, caller: &str, account: Option<&str>) -> Vec<UserMessage> {
    load(dir)
        .messages
        .into_iter()
        .filter(|m| !m.fallback && !m.shown_by.contains(caller))
        .filter(|m| match (&m.account, account) {
            (None, _) => true,
            (Some(a), Some(c)) => same_account(a, c),
            (Some(_), None) => false,
        })
        .map(|m| UserMessage {
            id: m.id,
            title: m.title,
            body: m.body,
            at: m.at,
        })
        .collect()
}

/// Windows account names compare without case, and may come as `COMPUTER\name`.
fn same_account(a: &str, b: &str) -> bool {
    let short = |s: &str| s.rsplit('\\').next().unwrap_or(s).to_string();
    if cfg!(windows) {
        short(a).eq_ignore_ascii_case(&short(b))
    } else {
        a == b
    }
}

/// `caller`'s tray showed message `id`.
pub fn shown(dir: &Path, caller: &str, id: &str) {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut b = load(dir);
    let Some(m) = b.messages.iter_mut().find(|m| m.id == id) else {
        return;
    };
    if m.shown_by.insert(caller.to_string()) {
        save(dir, &b);
    }
}

/// Hand a message to the people at this device: to the trays when one runs, otherwise at once
/// through [`fallback`]. What the command's acknowledgement says.
pub fn deliver(
    sys: &dyn Sys,
    dir: &Path,
    id: &str,
    title: &str,
    body: &str,
    account: Option<&str>,
    now: DateTime<Utc>,
) -> (CommandStatus, String) {
    post(dir, id, title, body, account, now);
    let trays = trays_alive();
    if trays > 0 {
        return (
            CommandStatus::Done,
            format!("handed to the MyDM tray in {trays} session(s); shown as a notification"),
        );
    }
    let r = fallback(sys, title, body, account);
    mark_fallback(dir, id);
    r
}

fn mark_fallback(dir: &Path, id: &str) {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut b = load(dir);
    if let Some(m) = b.messages.iter_mut().find(|m| m.id == id) {
        m.fallback = true;
        save(dir, &b);
    }
}

/// Every minute: messages no tray showed within [`TRAY_GRACE`] go out through [`fallback`] once.
pub fn tick(dir: &Path, sys: &dyn Sys, now: DateTime<Utc>) {
    let due: Vec<Stored> = {
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut b = load(dir);
        let grace = Duration::from_std(TRAY_GRACE).unwrap_or(Duration::minutes(1));
        let mut due = vec![];
        for m in b.messages.iter_mut() {
            if !m.fallback && m.shown_by.is_empty() && now - m.at >= grace {
                m.fallback = true;
                due.push(m.clone());
            }
        }
        if !due.is_empty() {
            save(dir, &b);
        }
        due
    };
    for m in due {
        let (status, detail) = fallback(sys, &m.title, &m.body, m.account.as_deref());
        tracing::info!(id = %m.id, ?status, %detail, "no tray showed a message from IT; delivered it directly");
    }
}

/// The message without a tray. Linux and FreeBSD: a notification on each signed-in desktop's
/// session bus (Linux, through logind), and `wall` plus the console for terminals; Windows:
/// `msg.exe` to every session, or to the account's.
pub fn fallback(
    sys: &dyn Sys,
    title: &str,
    body: &str,
    account: Option<&str>,
) -> (CommandStatus, String) {
    let text = if body.is_empty() {
        title.to_string()
    } else {
        format!("{title}: {body}")
    };
    if sys.platform() == Platform::Windows {
        let to = account.unwrap_or("*");
        return match sys.run("msg.exe", &[to, "/TIME:3600", &text]) {
            Ok(o) if o.ok() => (CommandStatus::Done, "sent through msg.exe".into()),
            Ok(o) => (
                CommandStatus::Failed,
                format!("msg.exe exited {}: {}", o.code, o.text()),
            ),
            Err(e) => (CommandStatus::Failed, format!("msg.exe: {e}")),
        };
    }
    let mut ways = vec![];
    let desktops = if sys.platform() == Platform::Linux {
        desktop_notify(sys, title, body, account)
    } else {
        0
    };
    if desktops > 0 {
        ways.push(format!("sent to the desktop of {desktops} session(s)"));
    }
    // A headless server's screen (the system console) gets it too, so it shows at a login prompt.
    let console = account.is_none()
        && sys
            .run(
                "sh",
                &["-c", "printf '\\n%s\\n' \"$1\" > /dev/console", "sh", &text],
            )
            .is_ok_and(|o| o.ok());
    // On standard input: FreeBSD's and BusyBox's `wall` take a file name as their argument,
    // util-linux's reads standard input when given none.
    let wall = match sys.run_input("wall", &[], format!("{text}\n").as_bytes()) {
        Ok(o) if o.ok() => Ok(()),
        Ok(o) => Err(format!("wall exited {}: {}", o.code, o.text())),
        Err(e) => Err(format!("wall: {e}")),
    };
    match wall {
        Ok(()) => ways.push("sent through wall".into()),
        Err(e) if ways.is_empty() && !console => return (CommandStatus::Failed, e),
        // No `wall` (minimal embedded images): the console or a desktop was enough.
        Err(_) => {}
    }
    if console && ways.is_empty() {
        ways.push("shown on the console".into());
    }
    (CommandStatus::Done, ways.join("; "))
}

/// Linux: `org.freedesktop.Notifications.Notify` on the session bus of each person signed in to
/// a desktop here (or only `account`'s), asked as that person (`runuser`), critical so it stays
/// until closed. How many took it.
fn desktop_notify(sys: &dyn Sys, title: &str, body: &str, account: Option<&str>) -> usize {
    let mut n = 0;
    for (uid, name) in crate::schedule::graphical_users(sys) {
        if account.is_some_and(|a| a != name) {
            continue;
        }
        let run = format!("/run/user/{uid}");
        if !sys.path_exists(&Path::new(&run).join("bus")) {
            continue;
        }
        let xdg = format!("XDG_RUNTIME_DIR={run}");
        let bus = format!("DBUS_SESSION_BUS_ADDRESS=unix:path={run}/bus");
        // Notify(app_name s, replaces_id u, app_icon s, summary s, body s, actions as,
        // hints a{sv}, expire_timeout i); the body is escaped for servers that take markup.
        let body = escape_markup(body);
        let args = [
            "-u",
            name.as_str(),
            "--",
            "env",
            &xdg,
            &bus,
            "busctl",
            "--user",
            "--timeout=5",
            "call",
            "org.freedesktop.Notifications",
            "/org/freedesktop/Notifications",
            "org.freedesktop.Notifications",
            "Notify",
            "susssasa{sv}i",
            "MyDM",
            "0",
            "dialog-information",
            title,
            &body,
            "0",
            "2",
            "urgency",
            "y",
            "2",
            "category",
            "s",
            "x-mydm.message",
            "0",
        ];
        if sys.run("runuser", &args).is_ok_and(|o| o.ok()) {
            n += 1;
        }
    }
    n
}

/// The body markup of the notification specification: `&`, `<` and `>` escaped, so nothing in a
/// message turns into markup or a link.
pub fn escape_markup(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;

    struct Dir(PathBuf);
    impl Dir {
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn dir() -> Dir {
        let d = std::env::temp_dir().join(format!("mydm-messages-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&d).unwrap();
        Dir(d)
    }

    #[test]
    fn a_tray_shows_each_message_once_per_caller() {
        let d = dir();
        let now = Utc::now();
        post(d.path(), "c1", "Maintenance", "Tonight at 8", None, now);
        let p = pending_for(d.path(), "uid:1000", None);
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].body, "Tonight at 8");
        shown(d.path(), "uid:1000", "c1");
        assert!(pending_for(d.path(), "uid:1000", None).is_empty());
        // Another person's tray still shows it.
        assert_eq!(pending_for(d.path(), "uid:1001", None).len(), 1);
        // An unknown id changes nothing.
        shown(d.path(), "uid:1000", "nope");
    }

    #[test]
    fn a_message_for_an_account_reaches_only_that_account() {
        let d = dir();
        post(
            d.path(),
            "r1",
            "Password reset",
            "x",
            Some("alice"),
            Utc::now(),
        );
        assert!(any_for_an_account(d.path()));
        assert_eq!(pending_for(d.path(), "uid:1000", Some("alice")).len(), 1);
        assert!(pending_for(d.path(), "uid:1001", Some("bob")).is_empty());
        assert!(pending_for(d.path(), "uid:1002", None).is_empty());
    }

    #[test]
    fn old_messages_go_and_at_most_twenty_are_kept() {
        let d = dir();
        let now = Utc::now();
        post(d.path(), "old", "a", "", None, now - Duration::hours(30));
        for i in 0..25 {
            post(
                d.path(),
                &format!("m{i}"),
                "t",
                "",
                None,
                now + Duration::seconds(i),
            );
        }
        let p = pending_for(d.path(), "uid:1000", None);
        assert_eq!(p.len(), KEEP_MAX);
        assert!(p.iter().all(|m| m.id != "old" && m.id != "m0"));
    }

    #[test]
    fn control_characters_are_dropped_and_lines_kept() {
        let d = dir();
        post(
            d.path(),
            "c",
            "Ti\x1b[31mtle",
            "one\ntwo\x07",
            None,
            Utc::now(),
        );
        let p = &pending_for(d.path(), "uid:1", None)[0];
        assert_eq!(p.title, "Ti[31mtle");
        assert_eq!(p.body, "one\ntwo");
    }

    #[test]
    fn unshown_messages_fall_back_once_after_the_grace() {
        let d = dir();
        let sys = FakeSys::new(Platform::Linux);
        let now = Utc::now();
        post(d.path(), "c1", "IT", "hello", None, now);
        tick(d.path(), &sys, now);
        assert!(
            !sys.ran().iter().any(|c| c.starts_with("wall")),
            "too early"
        );
        tick(d.path(), &sys, now + Duration::minutes(2));
        assert_eq!(
            sys.ran().iter().filter(|c| c.starts_with("wall")).count(),
            1
        );
        // Delivered: trays no longer show it, and the next tick leaves it alone.
        assert!(pending_for(d.path(), "uid:1000", None).is_empty());
        tick(d.path(), &sys, now + Duration::minutes(3));
        assert_eq!(
            sys.ran().iter().filter(|c| c.starts_with("wall")).count(),
            1
        );
    }

    #[test]
    fn a_shown_message_never_falls_back() {
        let d = dir();
        let sys = FakeSys::new(Platform::Windows);
        let now = Utc::now();
        post(d.path(), "c1", "IT", "hello", None, now);
        shown(d.path(), "session:1", "c1");
        tick(d.path(), &sys, now + Duration::minutes(5));
        assert!(!sys.ran().iter().any(|c| c.contains("msg.exe")));
    }

    #[test]
    fn markup_is_escaped() {
        assert_eq!(
            escape_markup("<a href=\"x\">&</a>"),
            "&lt;a href=\"x\"&gt;&amp;&lt;/a&gt;"
        );
    }
}
