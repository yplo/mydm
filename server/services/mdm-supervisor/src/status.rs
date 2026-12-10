// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! System status for the web admin (PLAN.md, "First-run setup, recovery and system status in the
//! web admin"): the supervisor's state, the step it is on with its progress, a short log and the
//! services, served at `/system/v1/status` and streamed at `/system/v1/events` even while the
//! admin API and the database are down. Nothing here is secret: no tenant, device or key data.

use serde::Serialize;
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{broadcast, Mutex};

/// What the server is doing as a whole. New states may be added (wire enums are additive; the
/// console treats an unknown state like `starting`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// Services are starting and the admin API isn't answering yet.
    Starting,
    /// The admin API answers and no service keeps failing.
    Running,
    /// Started once, but now the admin API doesn't answer or a service keeps failing.
    Degraded,
    /// Shutting down.
    Stopping,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Step {
    pub name: String,
    /// Which service reported it, when one did.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    pub done: u64,
    pub of: u64,
    /// 0–100 when `of` is known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub percent: Option<u8>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LogLine {
    /// Unix seconds.
    pub at: u64,
    pub text: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ServiceView {
    pub name: String,
    pub running: bool,
    pub restarts: u32,
    pub failing: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_exit: Option<String>,
    /// The service's last line on standard error (usually why it stopped), with credentials in
    /// URLs and MyDM bearer secrets blanked out (`redact`), at most 300 characters.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// Make a service's output line safe for the public status page: strip terminal colours, blank
/// `user:password@` in URLs and MyDM secrets (`mdmdev_…`, `mdmses_…`, `mdmapi_…`, `mdmenr_…`,
/// `mdmlch_…`), and shorten to 300 characters.
pub fn redact(line: &str) -> String {
    let mut s = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            // ESC [ … letter
            while let Some(&n) = chars.peek() {
                chars.next();
                if n.is_ascii_alphabetic() {
                    break;
                }
            }
            continue;
        }
        s.push(c);
    }
    let words: Vec<String> = s
        .split(' ')
        .map(|w| {
            let mut w = w.to_string();
            if let Some(i) = w.find("://") {
                if let Some(at) = w[i + 3..].find('@') {
                    w.replace_range(i + 3..i + 3 + at, "***");
                }
            }
            for p in ["mdmdev_", "mdmses_", "mdmapi_", "mdmenr_", "mdmlch_"] {
                if let Some(i) = w.find(p) {
                    let end = w[i..]
                        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                        .map_or(w.len(), |e| i + e);
                    w.replace_range(i..end, &format!("{p}***"));
                }
            }
            w
        })
        .collect();
    words.join(" ").trim().chars().take(300).collect()
}

/// The document `/system/v1/status` returns (`v` 1; fields are only ever added).
#[derive(Debug, Clone, Serialize)]
pub struct Snapshot {
    pub v: u32,
    pub state: State,
    /// The server's version: only in answers to a signed-in admin or while the host updater waits
    /// for it (`front.rs`), never in the event stream.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<&'static str>,
    pub role: String,
    /// Unix seconds when the current state began.
    pub since: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub step: Option<Step>,
    pub services: Vec<ServiceView>,
    pub log: Vec<LogLine>,
}

const LOG_LINES: usize = 50;

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

struct Inner {
    state: State,
    since: u64,
    step: Option<Step>,
    log: VecDeque<LogLine>,
    services: Vec<ServiceView>,
    /// Until when the host updater may read the version without a credential.
    update_until: Option<Instant>,
}

/// Longest time the version stays readable for a waiting host updater.
const HOST_UPDATE_WINDOW: Duration = Duration::from_secs(15 * 60);

#[derive(Clone)]
pub struct Status {
    inner: Arc<Mutex<Inner>>,
    role: String,
    tx: broadcast::Sender<Snapshot>,
}

impl Status {
    pub fn new(role: &str, services: &[&str]) -> Self {
        let (tx, _) = broadcast::channel(64);
        Status {
            inner: Arc::new(Mutex::new(Inner {
                state: State::Starting,
                since: now(),
                step: None,
                log: VecDeque::new(),
                services: services
                    .iter()
                    .map(|n| ServiceView {
                        name: n.to_string(),
                        running: false,
                        restarts: 0,
                        failing: false,
                        last_exit: None,
                        last_error: None,
                    })
                    .collect(),
                update_until: None,
            })),
            role: role.to_string(),
            tx,
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Snapshot> {
        self.tx.subscribe()
    }

    pub async fn snapshot(&self) -> Snapshot {
        let i = self.inner.lock().await;
        self.snap(&i)
    }

    fn snap(&self, i: &Inner) -> Snapshot {
        Snapshot {
            v: 1,
            state: i.state,
            version: None,
            role: self.role.clone(),
            since: i.since,
            step: i.step.clone(),
            services: i.services.clone(),
            log: i.log.iter().cloned().collect(),
        }
    }

    async fn update(&self, f: impl FnOnce(&mut Inner)) {
        let snap = {
            let mut i = self.inner.lock().await;
            f(&mut i);
            self.snap(&i)
        };
        let _ = self.tx.send(snap);
    }

    pub async fn state(&self) -> State {
        self.inner.lock().await.state
    }

    pub async fn set_state(&self, s: State) {
        self.update(|i| {
            if i.state != s {
                i.state = s;
                i.since = now();
                push_log(i, format!("Server is {}", describe(s)));
                if s == State::Running {
                    i.step = None;
                }
            }
        })
        .await;
    }

    pub async fn log(&self, text: impl Into<String>) {
        let text = text.into();
        self.update(|i| push_log(i, text)).await;
    }

    /// A progress report from a service (see `parse_progress`). A finished step stays visible
    /// until the next one, so the page shows "12 of 12" rather than flickering away.
    pub async fn progress(&self, service: &str, mut step: Step) {
        step.service = Some(service.to_string());
        step.percent = (step.of > 0).then(|| (step.done.min(step.of) * 100 / step.of) as u8);
        let line = if step.of > 0 {
            format!("{service}: {} ({} of {})", step.name, step.done, step.of)
        } else {
            format!("{service}: {}", step.name)
        };
        self.update(|i| {
            i.step = Some(step);
            push_log(i, line);
        })
        .await;
    }

    pub async fn service(&self, idx: usize, f: impl FnOnce(&mut ServiceView)) {
        self.update(|i| {
            if let Some(s) = i.services.get_mut(idx) {
                f(s)
            }
        })
        .await;
    }

    /// The host updater waits for this server's version, or has finished.
    pub async fn host_update(&self, waiting: bool) {
        self.inner.lock().await.update_until = waiting.then(|| Instant::now() + HOST_UPDATE_WINDOW);
    }

    /// Whether a host update is being finished right now (`host_update`).
    pub async fn host_update_waiting(&self) -> bool {
        self.inner
            .lock()
            .await
            .update_until
            .is_some_and(|t| Instant::now() < t)
    }

    pub async fn any_failing(&self) -> bool {
        self.inner.lock().await.services.iter().any(|s| s.failing)
    }
}

fn push_log(i: &mut Inner, text: String) {
    i.log.push_back(LogLine { at: now(), text });
    while i.log.len() > LOG_LINES {
        i.log.pop_front();
    }
}

fn describe(s: State) -> &'static str {
    match s {
        State::Starting => "starting",
        State::Running => "running",
        State::Degraded => "degraded",
        State::Stopping => "stopping",
    }
}

/// `MDM-PROGRESS {"step":"Updating the database","done":3,"of":12}` from a service's standard
/// output (written by `mdm_db::report_progress`). Anything else is `None`.
pub fn parse_progress(line: &str) -> Option<Step> {
    let json = line.trim().strip_prefix("MDM-PROGRESS ")?;
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    let name = v["step"].as_str()?.chars().take(200).collect();
    Some(Step {
        name,
        service: None,
        done: v["done"].as_u64().unwrap_or(0),
        of: v["of"].as_u64().unwrap_or(0),
        percent: None,
    })
}

/// `MDM-HOST-UPDATE waiting|finished` from `mdm-api` (`mdm_db::report_host_update`).
pub fn parse_host_update(line: &str) -> Option<bool> {
    match line.trim().strip_prefix("MDM-HOST-UPDATE ")? {
        "waiting" => Some(true),
        "finished" => Some(false),
        _ => None,
    }
}

/// The next state from what the supervisor sees: whether the admin API answers, whether a service
/// keeps failing, and whether it has ever been running.
pub fn next_state(current: State, api_ready: bool, failing: bool, was_running: bool) -> State {
    if current == State::Stopping {
        return State::Stopping;
    }
    match (api_ready, failing) {
        (true, false) => State::Running,
        // A service that keeps failing is a problem whether or not the server ever ran.
        (_, true) => State::Degraded,
        _ if was_running => State::Degraded,
        (false, false) => State::Starting,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_output_for_the_public_page() {
        assert_eq!(
            redact("\u{1b}[31mError:\u{1b}[0m connecting to postgres://mdm:secret@db:5432/mdm"),
            "Error: connecting to postgres://***@db:5432/mdm"
        );
        assert_eq!(
            redact("bad token mdmdev_0123abcd, and mdmses_xyz."),
            "bad token mdmdev_***, and mdmses_***."
        );
        assert_eq!(redact(&"x".repeat(500)).len(), 300);
    }

    #[test]
    fn parses_progress_lines() {
        let s = parse_progress(r#"MDM-PROGRESS {"step":"Updating the database","done":3,"of":12}"#)
            .unwrap();
        assert_eq!(
            (s.name.as_str(), s.done, s.of),
            ("Updating the database", 3, 12)
        );
        assert!(parse_progress("2026-11-30 INFO mdm_api: listening").is_none());
        assert!(parse_progress("MDM-PROGRESS not json").is_none());
        assert!(parse_progress(r#"MDM-PROGRESS {"done":1}"#).is_none());
    }

    #[test]
    fn state_follows_api_and_failures() {
        use State::*;
        assert_eq!(next_state(Starting, false, false, false), Starting);
        assert_eq!(next_state(Starting, true, false, false), Running);
        assert_eq!(next_state(Running, false, false, true), Degraded);
        assert_eq!(next_state(Degraded, true, false, true), Running);
        assert_eq!(next_state(Running, true, true, true), Degraded);
        assert_eq!(next_state(Starting, false, true, false), Degraded);
        assert_eq!(next_state(Stopping, true, false, true), Stopping);
    }

    #[tokio::test]
    async fn progress_sets_percent_and_logs() {
        let st = Status::new("server", &["mdm-api"]);
        let mut rx = st.subscribe();
        st.progress(
            "mdm-api",
            Step {
                name: "Updating the database".into(),
                service: None,
                done: 3,
                of: 12,
                percent: None,
            },
        )
        .await;
        let snap = rx.recv().await.unwrap();
        let step = snap.step.unwrap();
        assert_eq!(step.percent, Some(25));
        assert_eq!(step.service.as_deref(), Some("mdm-api"));
        assert!(snap.log.last().unwrap().text.contains("3 of 12"));
        st.set_state(State::Running).await;
        let s = st.snapshot().await;
        assert!(s.step.is_none() && s.state == State::Running);
    }
}
