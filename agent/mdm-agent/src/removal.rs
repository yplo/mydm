// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Removal requests on the device (docs/design/removal-requests.md): a person asks, through the
//! tray or `mydm-agent request-removal`, to take the device out of management. The agent names
//! the account from the local connection, keeps the server's last answer in `removal.json`, and
//! before it carries out an approved request it tells the people signed in and waits
//! `notice_secs`, counted on the service's monotonic clock.
//!
//! The command is not acknowledged while the notice runs and is carried out only when the server
//! hands it out again afterwards, so an admin can still take the approval back.

use crate::kiosk_unlock::{Countdown, Mono};
use crate::net::Client;
use crate::state::write_private;
use crate::sys::Sys;
use anyhow::Result;
use mdm_core::policy::{Command, MergedPolicy};
use mdm_core::removal::{
    NewRemovalRequest, RemovalAnswer, RemovalSetting, RemovalStatus, RequestState,
    MAX_NOTICE_MINUTES, PATH,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;
use std::sync::Mutex;
use uuid::Uuid;

const FILE: &str = "removal.json";
/// The sync round, the local socket and the minute tick all change the file.
static FILE_LOCK: Mutex<()> = Mutex::new(());

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Notice {
    command_id: Uuid,
    left: Countdown,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
struct Held {
    /// The server's last answer; `None`: not asked yet, or an older server.
    #[serde(default)]
    answer: Option<RemovalAnswer>,
    /// The account that sent the open request: only it (or root) takes the request back.
    #[serde(default)]
    by: Option<String>,
    #[serde(default)]
    notice: Option<Notice>,
}

fn load(dir: &Path) -> Held {
    std::fs::read(dir.join(FILE))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn update<T>(dir: &Path, f: impl FnOnce(&mut Held) -> T) -> Result<T> {
    let _g = FILE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let before = load(dir);
    let mut h = before.clone();
    let out = f(&mut h);
    if h != before {
        write_private(&dir.join(FILE), &serde_json::to_vec_pretty(&h)?)?;
    }
    Ok(out)
}

fn setting(merged: &MergedPolicy) -> Option<RemovalSetting> {
    RemovalSetting::allowed(merged.settings.iter().map(|s| &s.setting))
}

fn open(a: &RemovalAnswer) -> bool {
    a.request
        .as_ref()
        .is_some_and(|r| matches!(r.state, RequestState::Pending | RequestState::Approved))
}

/// Once a round: the server's answer, while a request is open or none was ever fetched under a
/// policy that allows requests. Most devices never have one, so they ask once.
pub async fn refresh(client: &Client, dir: &Path, merged: &MergedPolicy) -> Result<()> {
    let h = load(dir);
    let due = match &h.answer {
        Some(a) => open(a) || a.ask_again_at.is_some_and(|t| t <= crate::clock::now()),
        None => setting(merged).is_some(),
    };
    if !due {
        return Ok(());
    }
    let r = client.get(PATH, None).await?;
    if r.status == reqwest::StatusCode::NOT_FOUND {
        return Ok(()); // an older server: the menu keeps the entry hidden
    }
    let a: RemovalAnswer = r.ok()?.json()?;
    update(dir, |h| h.answer = Some(a))
}

/// What the user's apps show: absent unless the policy allows requests, one is open or the
/// device is about to leave.
pub fn status(dir: &Path, merged: &MergedPolicy) -> Option<RemovalStatus> {
    let h = load(dir);
    let set = setting(merged);
    let leaving_secs = h.notice.as_ref().map(|n| n.left.left(&Mono::now()));
    let a = h.answer?;
    if set.is_none() && !open(&a) && leaving_secs.is_none() {
        return None;
    }
    let waits = a.ask_again_at.filter(|t| *t > crate::clock::now());
    Some(RemovalStatus {
        can_request: set.is_some() && !open(&a) && waits.is_none(),
        instructions: set.and_then(|s| s.instructions),
        ask_again_at: waits,
        request: a.request,
        leaving_secs,
    })
}

async fn call(client: &Client, body: Option<&NewRemovalRequest>) -> Result<RemovalAnswer, String> {
    let r = match body {
        Some(b) => client.post(PATH, b).await,
        None => client.delete(PATH).await,
    }
    .map_err(|_| "the server can't be reached".to_string())?;
    if r.status == reqwest::StatusCode::NOT_FOUND {
        return Err("the server doesn't take removal requests".into());
    }
    if !r.status.is_success() {
        let msg = r
            .json::<Value>()
            .ok()
            .and_then(|v| v.pointer("/error/message")?.as_str().map(String::from))
            .unwrap_or_else(|| format!("the server answered {}", r.status.as_u16()));
        return Err(msg.chars().take(200).collect());
    }
    r.json()
        .map_err(|_| "the server's answer can't be read".to_string())
}

/// Send the request of `account`, the one the local connection belongs to.
pub async fn request(
    client: &Client,
    dir: &Path,
    merged: &MergedPolicy,
    reason: &str,
    account: Option<String>,
) -> Result<RemovalAnswer, String> {
    if setting(merged).is_none() {
        return Err("removal requests aren't allowed on this device".into());
    }
    let reason = mdm_core::removal::clean(reason, mdm_core::removal::MAX_REASON)
        .ok_or("a reason is needed")?;
    let already = load(dir).answer.as_ref().is_some_and(open);
    let body = NewRemovalRequest {
        reason,
        user: account.clone(),
    };
    let a = call(client, Some(&body)).await?;
    update(dir, |h| {
        h.answer = Some(a.clone());
        if !already {
            h.by = account;
        }
    })
    .map_err(|_| "the request was sent, but couldn't be noted on this device".to_string())?;
    Ok(a)
}

/// Take a pending request back: only the account that sent it, or root.
pub async fn withdraw(
    client: &Client,
    dir: &Path,
    account: Option<&str>,
    root: bool,
) -> Result<RemovalAnswer, String> {
    let by = load(dir).by;
    if !root && (account.is_none() || by.as_deref() != account) {
        return Err("another person sent this request".into());
    }
    let a = call(client, None).await?;
    update(dir, |h| h.answer = Some(a.clone()))
        .map_err(|_| "the answer couldn't be noted on this device".to_string())?;
    Ok(a)
}

/// Seconds an approved unenroll still waits: starts the notice (`true`: people must be told now)
/// the first time the command arrives. `None`: carry it out.
pub fn hold(dir: &Path, c: &Command, anyone_signed_in: bool) -> Result<Option<(u64, bool)>> {
    let secs = c
        .params
        .get("notice_secs")
        .and_then(Value::as_u64)
        .unwrap_or(0)
        .min(u64::from(MAX_NOTICE_MINUTES) * 60);
    let m = Mono::now();
    update(dir, |h| {
        if let Some(n) = h.notice.as_ref().filter(|n| n.command_id == c.command_id) {
            let left = n.left.left(&m);
            return (left > 0).then_some((left, false));
        }
        if secs == 0 || !anyone_signed_in {
            return None;
        }
        h.notice = Some(Notice {
            command_id: c.command_id,
            left: Countdown::new(secs, &m),
        });
        Some((secs, true))
    })
}

/// The commands this round's sync handed out: a notice whose command is gone (the admin took
/// the approval back, or it expired) ends.
pub fn settle(dir: &Path, handed_out: &[Uuid]) -> Result<()> {
    update(dir, |h| {
        if h.notice
            .as_ref()
            .is_some_and(|n| !handed_out.contains(&n.command_id))
        {
            h.notice = None;
        }
    })
}

/// Seconds until the running notice ends (at least 1), so the next round comes in time.
pub fn next_round(dir: &Path) -> Option<u64> {
    load(dir).notice.map(|n| n.left.left(&Mono::now()).max(1))
}

/// Save what is left of the notice, once a minute, so a restart carries on from there.
pub fn tick(dir: &Path) {
    if load(dir).notice.is_none() {
        return;
    }
    let m = Mono::now();
    let saved = update(dir, |h| {
        if let Some(n) = &mut h.notice {
            n.left.tick(&m);
        }
    });
    if let Err(e) = saved {
        tracing::warn!(error = %format!("{e:#}"), "removal notice");
    }
}

/// Forget requests and notices (after unenroll).
pub fn clear(dir: &Path) {
    let _g = FILE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _ = std::fs::remove_file(dir.join(FILE));
}

/// Whether anyone is signed in to be told. A stand-in for tests has somebody.
pub fn anyone_signed_in(sys: &dyn Sys) -> bool {
    !sys.is_real() || !crate::script_exec::sessions().is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration, Utc};
    use serde_json::json;

    fn command(params: Value) -> Command {
        serde_json::from_value(json!({
            "format": "command@1", "tenant_id": Uuid::nil(), "device_id": Uuid::nil(),
            "command_id": Uuid::new_v4(), "type": "unenroll", "params": params,
            "issued_at": Utc::now(), "expires_at": Utc::now() + Duration::days(90),
        }))
        .unwrap()
    }

    /// A folder of its own per test, gone when the test ends.
    struct TestDir(std::path::PathBuf);

    impl TestDir {
        fn new() -> Self {
            let d = std::env::temp_dir().join(format!("mdm-agent-removal-{}", Uuid::new_v4()));
            std::fs::create_dir_all(&d).unwrap();
            TestDir(d)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn the_notice_runs_once_and_survives_a_restart() {
        let dir = TestDir::new();
        let c = command(json!({"notice_secs": 300}));
        assert_eq!(hold(dir.path(), &c, true).unwrap(), Some((300, true)));
        let (left, tell) = hold(dir.path(), &c, true).unwrap().unwrap();
        assert!(left <= 300 && !tell);
        assert!(next_round(dir.path()).unwrap() <= 300);
        // Another run of the service carries on from what was saved.
        update(dir.path(), |h| {
            let n = h.notice.as_mut().unwrap();
            n.left.run = Some("before".into());
            n.left.remaining_secs = 40;
        })
        .unwrap();
        tick(dir.path());
        assert_eq!(hold(dir.path(), &c, true).unwrap(), Some((40, false)));
        // Over: the command is carried out.
        update(dir.path(), |h| {
            h.notice.as_mut().unwrap().left.remaining_secs = 0;
        })
        .unwrap();
        assert_eq!(hold(dir.path(), &c, true).unwrap(), None);
    }

    #[test]
    fn no_notice_without_people_or_time() {
        let dir = TestDir::new();
        for (params, signed_in) in [
            (json!({"notice_secs": 300}), false),
            (json!({"notice_secs": 0}), true),
            (json!({}), true),
        ] {
            assert_eq!(hold(dir.path(), &command(params), signed_in).unwrap(), None);
        }
        let long = command(json!({"notice_secs": 999_999}));
        assert_eq!(hold(dir.path(), &long, true).unwrap(), Some((3600, true)));
    }

    #[test]
    fn a_withdrawn_approval_ends_the_notice() {
        let dir = TestDir::new();
        let c = command(json!({"notice_secs": 300}));
        hold(dir.path(), &c, true).unwrap();
        settle(dir.path(), &[c.command_id]).unwrap();
        assert!(next_round(dir.path()).is_some());
        settle(dir.path(), &[]).unwrap();
        assert!(next_round(dir.path()).is_none());
    }
}
