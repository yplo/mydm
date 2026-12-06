// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Offline codes on Windows and Linux (docs/contracts/v1.md §10 and §27): leaving a kiosk and
//! unenrolling with no network, with the same `unlock@1` codes as Android, and break-glass codes.
//!
//! Challenge codes: the device shows its ID and a fresh 8-digit challenge, IT reads back the code
//! the console makes for the action from the device's offline secret. Break-glass codes: made on
//! the device, escrowed in the credential vault as `breakglass:<action>` before they are armed
//! (`crate::credentials`), kept here only as a hash, single use.
//!
//! Where it is shown: on Windows an "Admin unlock" tile on the sign-in screen; on Linux the MyDM
//! unlock console (`mdm-agent kiosk-unlock` on a kiosk's tty6, `mdm-agent offline-unlock` in any
//! root shell). Both ask the service over its root/SYSTEM-only sign-in socket.
//!
//! **No clock** (owner, 3 Dec 2026, §27.1): the challenge's life, the lockout and the kiosk pause
//! are counted on the service's monotonic clock ([`Mono`]), never the date and time, so a wrong
//! or corrected clock changes nothing. What is left of a lockout or a pause is saved at least
//! every minute ([`tick`]); after a restart it carries on from what was saved, so a restart never
//! shortens a lockout or lengthens a pause. A challenge dies with the process that made it.
//!
//! Rules: a challenge lasts 15 minutes and is used once, right or wrong; wrong codes (challenge
//! or break-glass) lock the prompt after 5 tries for 1 minute, doubling up to an hour
//! (`unlock::lockout_secs`); nothing is logged but the outcome, and the outcomes go to the server
//! as events at the next report.

use crate::state::{write_private, State};
use anyhow::Result;
use chrono::{DateTime, Duration, Utc};
use mdm_core::api::DeviceEvent;
use mdm_core::user_signin::{LocalResponse, LocalResult};
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

const FILE: &str = "kiosk-unlock.json";
const CHALLENGE_SECS: u64 = 15 * 60;
const FREE_TRIES: u32 = 5;
/// Pause length when the setting doesn't say.
pub const DEFAULT_EXIT_MINUTES: i64 = 30;
/// The setting of §27.4.
pub const SETTING: &str = "mdm.offline_codes@1";
/// Events kept for the next report at most.
const MAX_EVENTS: usize = 50;

/// One process-wide lock around read-modify-write of the file: the socket, the vault round and
/// the tick all change it.
static FILE_LOCK: Mutex<()> = Mutex::new(());

/// The service's monotonic clock: an ID for this run of the process and seconds since it started.
/// No clock change moves it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mono {
    pub run: String,
    pub secs: u64,
}

static START: OnceLock<(String, std::time::Instant)> = OnceLock::new();

impl Mono {
    pub fn now() -> Mono {
        let (run, at) =
            START.get_or_init(|| (uuid::Uuid::new_v4().to_string(), std::time::Instant::now()));
        Mono {
            run: run.clone(),
            secs: at.elapsed().as_secs(),
        }
    }
}

/// Time left of a lockout or a pause, counted down on [`Mono`]. In another run (the service or
/// the machine restarted) it carries on from what was saved.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Countdown {
    pub remaining_secs: u64,
    #[serde(default)]
    pub run: Option<String>,
    #[serde(default)]
    pub at: u64,
}

impl Countdown {
    pub fn new(secs: u64, m: &Mono) -> Countdown {
        Countdown {
            remaining_secs: secs,
            run: Some(m.run.clone()),
            at: m.secs,
        }
    }
    pub fn left(&self, m: &Mono) -> u64 {
        if self.run.as_deref() == Some(m.run.as_str()) {
            self.remaining_secs
                .saturating_sub(m.secs.saturating_sub(self.at))
        } else {
            self.remaining_secs
        }
    }
    /// Save what is left and count on from now.
    pub(crate) fn tick(&mut self, m: &Mono) {
        *self = Countdown::new(self.left(m), m);
    }
}

/// A break-glass code armed on this device: the hash of the code and its vault version.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Armed {
    pub hash: String,
    pub counter: i64,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct UnlockState {
    #[serde(default)]
    pub challenge: Option<String>,
    #[serde(default)]
    pub challenge_action: Option<String>,
    #[serde(default)]
    pub challenge_run: Option<String>,
    #[serde(default)]
    pub challenge_mono: Option<u64>,
    #[serde(default)]
    pub failures: u32,
    #[serde(default)]
    pub lock: Option<Countdown>,
    #[serde(default)]
    pub pause: Option<Countdown>,
    /// When the pause should end by the clock: shown to people, never used to decide.
    #[serde(default)]
    pub suspended_until: Option<DateTime<Utc>>,
    /// Files written by agents before §27 held wall-clock times; converted on load.
    #[serde(default, skip_serializing)]
    pub challenge_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing)]
    pub locked_until: Option<DateTime<Utc>>,
    /// Armed break-glass codes by action.
    #[serde(default)]
    pub breakglass: BTreeMap<String, Armed>,
    /// Break-glass codes used and not replaced yet (action -> vault version).
    #[serde(default)]
    pub spent: BTreeMap<String, i64>,
    /// Outcomes for the next report.
    #[serde(default)]
    pub events: Vec<DeviceEvent>,
    /// A code was used: ask the server for a new offline secret at the next contact.
    #[serde(default)]
    pub rotate_secret: bool,
}

fn path(dir: &Path) -> PathBuf {
    dir.join(FILE)
}

fn read(dir: &Path) -> UnlockState {
    let mut s: UnlockState = std::fs::read(path(dir))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    // An older agent's wall-clock times (§27.6): what was left by the clock, capped.
    let m = Mono::now();
    let now = Utc::now();
    if let Some(u) = s.locked_until.take() {
        if s.lock.is_none() {
            let left = (u - now).num_seconds().clamp(0, 3600) as u64;
            if left > 0 {
                s.lock = Some(Countdown::new(left, &m));
            }
        }
    }
    if s.pause.is_none() {
        if let Some(u) = s.suspended_until.take() {
            let left = (u - now).num_seconds().clamp(0, 1440 * 60) as u64;
            if left > 0 {
                s.pause = Some(Countdown::new(left, &m));
                s.suspended_until = Some(now + Duration::seconds(left as i64));
            }
        }
    }
    if s.challenge_at.take().is_some() && s.challenge_run.is_none() {
        s.challenge = None;
    }
    s
}

/// The state as saved (for tests and the vault round).
pub fn load(dir: &Path) -> UnlockState {
    let _g = FILE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    read(dir)
}

fn save(dir: &Path, s: &UnlockState) -> Result<()> {
    write_private(&path(dir), &serde_json::to_vec_pretty(s)?)
}

/// Change the file under the process-wide lock.
fn update<T>(dir: &Path, f: impl FnOnce(&mut UnlockState) -> T) -> Result<T> {
    let _g = FILE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut s = read(dir);
    let out = f(&mut s);
    save(dir, &s)?;
    Ok(out)
}

/// When the kiosk comes back by the clock, while it is paused (for messages; the pause itself
/// is counted on the monotonic clock).
pub fn suspended_until(dir: &Path) -> Option<DateTime<Utc>> {
    suspended_at(dir, &Mono::now(), Utc::now())
}

fn suspended_at(dir: &Path, m: &Mono, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    let s = load(dir);
    let left = s.pause.as_ref()?.left(m);
    (left > 0).then(|| now + Duration::seconds(left as i64))
}

/// Pause the kiosk for `minutes` (the `pause_kiosk` command), or end a pause with 0. The kiosk
/// plugins act on it in this round's apply.
pub fn pause(dir: &Path, minutes: i64, now: DateTime<Utc>) -> Result<Option<DateTime<Utc>>> {
    pause_at(dir, minutes, &Mono::now(), now)
}

fn pause_at(
    dir: &Path,
    minutes: i64,
    m: &Mono,
    now: DateTime<Utc>,
) -> Result<Option<DateTime<Utc>>> {
    update(dir, |s| {
        if minutes > 0 {
            s.pause = Some(Countdown::new(minutes as u64 * 60, m));
            s.suspended_until = Some(now + Duration::minutes(minutes));
        } else {
            s.pause = None;
            s.suspended_until = None;
        }
        s.suspended_until
    })
}

/// Save what is left of a lockout and a pause (the service calls it every minute). Returns true
/// when a pause has just run out, so the kiosk can come back now.
pub fn tick(dir: &Path) -> bool {
    tick_at(dir, &Mono::now())
}

fn tick_at(dir: &Path, m: &Mono) -> bool {
    if !path(dir).exists() {
        return false;
    }
    update(dir, |s| {
        if let Some(l) = s.lock.as_mut() {
            l.tick(m);
            if l.remaining_secs == 0 {
                s.lock = None;
            }
        }
        let mut ended = false;
        if let Some(p) = s.pause.as_mut() {
            p.tick(m);
            if p.remaining_secs == 0 {
                s.pause = None;
                s.suspended_until = None;
                ended = true;
            }
        }
        ended
    })
    .unwrap_or(false)
}

/// How long an offline exit pauses the kiosk: the held policy's kiosk setting, else the default;
/// `None` when the policy has no kiosk or turns offline exit off (0).
pub fn exit_minutes(st: &State, platform: mdm_core::Platform) -> Option<i64> {
    exit_minutes_of(&crate::agent::held_merged(st, platform))
}

pub fn exit_minutes_of(merged: &mdm_core::policy::MergedPolicy) -> Option<i64> {
    let k = merged.settings.iter().find(|m| {
        matches!(
            m.setting.setting_type.as_str(),
            "windows.kiosk@1" | "linux.kiosk@1"
        )
    })?;
    let m = k.setting.value["offline_exit_minutes"]
        .as_i64()
        .unwrap_or(DEFAULT_EXIT_MINUTES);
    (m > 0).then_some(m.min(1440))
}

/// The held `mdm.offline_codes@1` value, if any.
pub fn config(merged: &mdm_core::policy::MergedPolicy) -> Option<&Value> {
    merged
        .settings
        .iter()
        .find(|m| m.setting.setting_type == SETTING)
        .map(|m| &m.setting.value)
}

/// What an offline code may do here (§27.2): the setting's `actions` (default `exit_kiosk`),
/// limited to what a desktop can do; `exit_kiosk` only on a kiosk with offline exit on.
pub fn actions_of(merged: &mdm_core::policy::MergedPolicy) -> Vec<String> {
    let listed: Vec<String> = match config(merged).and_then(|c| c["actions"].as_array()) {
        Some(a) => a
            .iter()
            .filter_map(|x| x.as_str())
            .map(String::from)
            .collect(),
        None => vec!["exit_kiosk".into()],
    };
    let kiosk = exit_minutes_of(merged).is_some();
    let mut out: Vec<String> = listed
        .into_iter()
        .filter(|a| match a.as_str() {
            "exit_kiosk" => kiosk,
            "unenroll" => true,
            _ => false,
        })
        .collect();
    // Second factors at the sign-in (contract §35.4): a person who can't use theirs gets in once
    // with a code from IT, whatever the offline codes setting lists.
    if crate::signin_factors::enabled(merged) {
        out.push(mdm_core::signin_factor::BYPASS_ACTION.into());
    }
    out
}

/// Actions that get a break-glass code here: the setting's `breakglass` within [`actions_of`].
pub fn breakglass_actions_of(merged: &mdm_core::policy::MergedPolicy) -> Vec<String> {
    let allowed = actions_of(merged);
    config(merged)
        .and_then(|c| c["breakglass"].as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str())
                .filter(|x| allowed.iter().any(|y| y == x))
                .map(String::from)
                .collect()
        })
        .unwrap_or_default()
}

/// `keep` (true) or `remove` for an offline unenroll.
pub fn keep_settings_of(merged: &mdm_core::policy::MergedPolicy) -> bool {
    config(merged).is_some_and(|c| c["unenroll_settings"] == "keep")
}

/// Hours after a view before a break-glass code is replaced.
pub fn grace_hours_of(merged: &mdm_core::policy::MergedPolicy) -> u32 {
    config(merged)
        .and_then(|c| c["after_view_grace_hours"].as_u64())
        .unwrap_or(24)
        .clamp(1, 720) as u32
}

/// Count a lockout or pause saved by an earlier run from now on (what was saved is left).
fn anchor(s: &mut UnlockState, m: &Mono) {
    for c in [s.lock.as_mut(), s.pause.as_mut()].into_iter().flatten() {
        if c.run.as_deref() != Some(m.run.as_str()) {
            *c = Countdown::new(c.remaining_secs, m);
        }
    }
}

fn locked(s: &mut UnlockState, m: &Mono, v: u32) -> Option<LocalResponse> {
    anchor(s, m);
    let left = s.lock.as_ref()?.left(m);
    (left > 0).then(|| {
        let mut r = LocalResponse::new(v, LocalResult::Locked);
        r.retry_after_secs = Some(left);
        r
    })
}

fn event(s: &mut UnlockState, kind: &str, data: Value, now: DateTime<Utc>) {
    s.events.push(DeviceEvent {
        event_type: kind.into(),
        at: now,
        data,
    });
    let over = s.events.len().saturating_sub(MAX_EVENTS);
    s.events.drain(..over);
}

/// A wrong code: count it and maybe lock.
fn wrong(s: &mut UnlockState, m: &Mono) {
    s.failures += 1;
    let wait = mdm_core::unlock::lockout_secs(s.failures, FREE_TRIES);
    if wait > 0 {
        s.lock = Some(Countdown::new(wait, m));
    }
}

/// A fresh challenge for `action`, with the device ID and what the device offers.
pub fn challenge(
    dir: &Path,
    st: &State,
    action: &str,
    offered: &[String],
    breakglass: &[String],
    v: u32,
    m: &Mono,
) -> LocalResponse {
    let c = format!("{:08}", rand::thread_rng().gen_range(0..100_000_000u32));
    let r = update(dir, |s| {
        if let Some(r) = locked(s, m, v) {
            return r;
        }
        s.challenge = Some(c.clone());
        s.challenge_action = Some(action.into());
        s.challenge_run = Some(m.run.clone());
        s.challenge_mono = Some(m.secs);
        let mut r = LocalResponse::new(v, LocalResult::Challenge);
        r.device_id = Some(st.device_id.to_string());
        r.challenge = Some(c.clone());
        r.offline_actions = offered.to_vec();
        r.breakglass_actions = breakglass
            .iter()
            .filter(|a| s.breakglass.contains_key(*a))
            .cloned()
            .collect();
        r
    });
    r.unwrap_or_else(|_| {
        LocalResponse::new(v, LocalResult::Failed).message("the device can't save the challenge")
    })
}

/// What a right code leads to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Granted {
    /// The kiosk is paused until then (by the clock, for display).
    Paused(DateTime<Utc>),
    /// The caller unenrolls the device now.
    Unenroll,
    /// The caller lets the account named at the prompt in without its second factor
    /// (`bypass_signin_factor`, contract §35.4).
    BypassFactor,
}

fn grant(
    s: &mut UnlockState,
    action: &str,
    minutes: i64,
    m: &Mono,
    now: DateTime<Utc>,
    v: u32,
) -> (LocalResponse, Option<Granted>) {
    s.failures = 0;
    s.lock = None;
    s.rotate_secret = true;
    let mut r = LocalResponse::new(v, LocalResult::Unlocked);
    if action == "unenroll" {
        r.message = Some("The device is being unenrolled.".into());
        return (r, Some(Granted::Unenroll));
    }
    if action == mdm_core::signin_factor::BYPASS_ACTION {
        r.message = Some("Sign in now; the second factor is skipped for 15 minutes.".into());
        return (r, Some(Granted::BypassFactor));
    }
    let until = now + Duration::minutes(minutes);
    s.pause = Some(Countdown::new(minutes as u64 * 60, m));
    s.suspended_until = Some(until);
    tracing::info!(%until, "kiosk paused by an offline code");
    r.suspended_until = Some(until);
    (r, Some(Granted::Paused(until)))
}

/// Check a challenge code for `action`. The challenge is spent either way.
#[allow(clippy::too_many_arguments)]
pub fn unlock(
    dir: &Path,
    st: &State,
    minutes: i64,
    action: &str,
    challenge: &str,
    code: &str,
    v: u32,
    m: &Mono,
    now: DateTime<Utc>,
) -> (LocalResponse, Option<Granted>) {
    let secret = st
        .offline_secret
        .as_deref()
        .and_then(mdm_core::envelope::unb64);
    let device = st.device_id.to_string();
    let out = update(dir, |s| {
        if let Some(r) = locked(s, m, v) {
            return (r, None);
        }
        // The code covers the action, so a challenge serves whichever action IT picks.
        let fresh = s.challenge.as_deref() == Some(challenge)
            && s.challenge_run.as_deref() == Some(m.run.as_str())
            && s.challenge_mono
                .is_some_and(|at| m.secs.saturating_sub(at) <= CHALLENGE_SECS);
        s.challenge = None;
        s.challenge_action = None;
        s.challenge_run = None;
        s.challenge_mono = None;
        let ok = fresh
            && secret.as_deref().is_some_and(|sec| {
                mdm_core::unlock::verify_code(sec, &device, action, challenge, code)
            });
        if ok {
            event(
                s,
                "offline_unlock.success",
                serde_json::json!({"action": action, "via": "challenge"}),
                now,
            );
            grant(s, action, minutes, m, now, v)
        } else {
            wrong(s, m);
            tracing::warn!(failures = s.failures, action, "wrong offline code");
            event(
                s,
                "offline_unlock.failed",
                serde_json::json!({"action": action, "via": "challenge",
                    "reason": if fresh { "wrong" } else { "challenge" }}),
                now,
            );
            (LocalResponse::new(v, LocalResult::WrongCode), None)
        }
    });
    out.unwrap_or_else(|_| {
        (
            LocalResponse::new(v, LocalResult::Failed).message("the device can't save the unlock"),
            None,
        )
    })
}

/// Check a break-glass code for `action` (§27.3). A right code is disarmed (written down) before
/// the caller acts on it.
#[allow(clippy::too_many_arguments)]
pub fn breakglass(
    dir: &Path,
    st: &State,
    minutes: i64,
    action: &str,
    code: &str,
    v: u32,
    m: &Mono,
    now: DateTime<Utc>,
) -> (LocalResponse, Option<Granted>) {
    let device = st.device_id.to_string();
    let out = update(dir, |s| {
        if let Some(r) = locked(s, m, v) {
            return (r, None);
        }
        let ok = s
            .breakglass
            .get(action)
            .is_some_and(|a| mdm_core::unlock::breakglass_verify(&a.hash, &device, action, code));
        let taken = if ok {
            s.breakglass.remove(action)
        } else {
            None
        };
        match taken {
            Some(armed) => {
                s.spent.insert(action.into(), armed.counter);
                event(
                    s,
                    "offline_unlock.breakglass_used",
                    serde_json::json!({"action": action, "counter": armed.counter}),
                    now,
                );
                tracing::warn!(action, counter = armed.counter, "break-glass code used");
                grant(s, action, minutes, m, now, v)
            }
            None => {
                wrong(s, m);
                tracing::warn!(failures = s.failures, action, "wrong break-glass code");
                event(
                    s,
                    "offline_unlock.failed",
                    serde_json::json!({"action": action, "via": "breakglass"}),
                    now,
                );
                (LocalResponse::new(v, LocalResult::WrongCode), None)
            }
        }
    });
    out.unwrap_or_else(|_| {
        (
            LocalResponse::new(v, LocalResult::Failed).message("the device can't save the unlock"),
            None,
        )
    })
}

/// Arm a break-glass code the vault now holds (version `counter`).
pub fn arm(dir: &Path, action: &str, hash: String, counter: i64) -> Result<()> {
    update(dir, |s| {
        s.breakglass.insert(action.into(), Armed { hash, counter });
        s.spent.remove(action);
    })
}

/// The armed code's vault version, and whether one was used and not replaced.
pub fn armed(dir: &Path, action: &str) -> (Option<i64>, bool) {
    let s = load(dir);
    (
        s.breakglass.get(action).map(|a| a.counter),
        s.spent.contains_key(action),
    )
}

/// Disarm the codes of actions no longer listed.
pub fn keep_only(dir: &Path, actions: &[String]) -> Result<()> {
    if !path(dir).exists() {
        return Ok(());
    }
    update(dir, |s| {
        s.breakglass.retain(|a, _| actions.iter().any(|x| x == a));
        s.spent.retain(|a, _| actions.iter().any(|x| x == a));
    })
}

/// The events waiting for the next report (removed once [`events_sent`] is called).
pub fn pending_events(dir: &Path) -> Vec<DeviceEvent> {
    load(dir).events
}

/// The report with the first `n` waiting events was accepted.
pub fn events_sent(dir: &Path, n: usize) -> Result<()> {
    if n == 0 {
        return Ok(());
    }
    update(dir, |s| {
        let n = n.min(s.events.len());
        s.events.drain(..n);
    })
}

/// Whether a code was used since the offline secret last changed.
pub fn secret_due(dir: &Path) -> bool {
    load(dir).rotate_secret
}

pub fn secret_rotated(dir: &Path) -> Result<()> {
    update(dir, |s| s.rotate_secret = false)
}

/// The setting itself (`mdm.offline_codes@1`): read where it is used (the sign-in socket, the
/// vault round); the plugin only checks it, so it is reported compliant rather than unsupported.
pub struct OfflineCodes;

impl crate::plugins::Plugin for OfflineCodes {
    fn name(&self) -> &'static str {
        "mdm.offline_codes"
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [mdm_core::Platform] {
        &[mdm_core::Platform::Windows, mdm_core::Platform::Linux]
    }
    fn apply(
        &self,
        sys: &dyn crate::sys::Sys,
        _id: &str,
        value: &Value,
        prev: Option<&Value>,
    ) -> crate::plugins::Applied {
        let known = ["exit_kiosk", "unenroll", "reset_passcode", "exit_lost_mode"];
        for key in ["actions", "breakglass"] {
            if let Some(list) = value.get(key) {
                let ok = list.as_array().is_some_and(|a| {
                    a.iter()
                        .all(|x| x.as_str().is_some_and(|x| known.contains(&x)))
                });
                if !ok {
                    return crate::plugins::Applied::failed(
                        format!("`{key}` lists an unknown action"),
                        None,
                    );
                }
            }
        }
        // Windows: an offline unenroll needs the Admin unlock tile on the sign-in screen, kiosk
        // or not (a kiosk setting registers it too; whichever is held keeps it there).
        let unenroll = value["actions"]
            .as_array()
            .is_some_and(|a| a.iter().any(|x| x == "unenroll"));
        if sys.platform() == mdm_core::Platform::Windows && unenroll {
            return match crate::plugins::kiosk::win_unlock_tile(sys, true) {
                Ok(changed) => crate::plugins::Applied::ok(
                    changed,
                    Some(serde_json::json!({"unlock_tile": true})),
                ),
                Err(e) => crate::plugins::Applied::failed(e, prev.cloned()),
            };
        }
        if prev.is_some_and(|p| p["unlock_tile"] == true) {
            let _ = crate::plugins::kiosk::win_unlock_tile(sys, false);
        }
        crate::plugins::Applied::ok(false, None)
    }
    fn remove(&self, sys: &dyn crate::sys::Sys, record: &Value) -> Result<(), String> {
        // A kiosk setting still held puts the tile back in its own apply.
        if record["unlock_tile"] == true {
            crate::plugins::kiosk::win_unlock_tile(sys, false)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(secret: &[u8]) -> State {
        let tenant = uuid::Uuid::now_v7();
        let mut st: State = serde_json::from_value(serde_json::json!({
            "server": "https://mdm.example",
            "device_id": uuid::Uuid::now_v7(),
            "tenant_id": tenant,
            "credential": "x",
            "trust": mdm_core::envelope::TrustStore::new(tenant, vec![]),
        }))
        .unwrap();
        st.offline_secret = Some(mdm_core::envelope::b64(secret));
        st
    }

    fn dir() -> PathBuf {
        let d = std::env::temp_dir().join(format!("mydm-kiosk-unlock-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn mono(run: &str, secs: u64) -> Mono {
        Mono {
            run: run.into(),
            secs,
        }
    }

    fn ask(d: &Path, st: &State, action: &str, m: &Mono) -> String {
        challenge(d, st, action, &[], &[], 1, m).challenge.unwrap()
    }

    fn code(st: &State, secret: &[u8], action: &str, ch: &str) -> String {
        mdm_core::unlock::unlock_code(secret, &st.device_id.to_string(), action, ch)
    }

    #[test]
    fn right_code_pauses_wrong_codes_lock() {
        let d = dir();
        let st = state(&[5u8; 32]);
        let m = mono("a", 100);
        let now = Utc::now();
        let ch = ask(&d, &st, "exit_kiosk", &m);
        // A code for another action doesn't open the kiosk.
        let other = code(&st, &[5u8; 32], "unenroll", &ch);
        assert_eq!(
            unlock(&d, &st, 30, "exit_kiosk", &ch, &other, 1, &m, now)
                .0
                .result,
            LocalResult::WrongCode
        );
        // The challenge was spent: the right code for it no longer works.
        let right = code(&st, &[5u8; 32], "exit_kiosk", &ch);
        assert_eq!(
            unlock(&d, &st, 30, "exit_kiosk", &ch, &right, 1, &m, now)
                .0
                .result,
            LocalResult::WrongCode
        );
        let ch = ask(&d, &st, "exit_kiosk", &m);
        let right = code(&st, &[5u8; 32], "exit_kiosk", &ch);
        let (r, g) = unlock(&d, &st, 30, "exit_kiosk", &ch, &right, 1, &m, now);
        assert_eq!(r.result, LocalResult::Unlocked);
        assert!(matches!(g, Some(Granted::Paused(_))));
        assert_eq!(load(&d).pause.unwrap().left(&m), 30 * 60);
        assert!(load(&d).rotate_secret);
        assert_eq!(
            load(&d).events.last().unwrap().event_type,
            "offline_unlock.success"
        );
        // A challenge for unenroll, answered right: the caller unenrolls.
        let ch = ask(&d, &st, "unenroll", &m);
        let right = code(&st, &[5u8; 32], "unenroll", &ch);
        assert_eq!(
            unlock(&d, &st, 30, "unenroll", &ch, &right, 1, &m, now).1,
            Some(Granted::Unenroll)
        );
        // Five wrong tries, then a wait.
        for _ in 0..5 {
            let ch = ask(&d, &st, "exit_kiosk", &m);
            unlock(&d, &st, 30, "exit_kiosk", &ch, "00000000", 1, &m, now);
        }
        assert_eq!(
            challenge(&d, &st, "exit_kiosk", &[], &[], 1, &m).result,
            LocalResult::Locked
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn expired_challenge_is_refused() {
        let d = dir();
        let st = state(&[6u8; 32]);
        let ch = ask(&d, &st, "exit_kiosk", &mono("a", 10));
        let right = code(&st, &[6u8; 32], "exit_kiosk", &ch);
        // 16 minutes of uptime later.
        let late = mono("a", 10 + 16 * 60);
        assert_eq!(
            unlock(&d, &st, 30, "exit_kiosk", &ch, &right, 1, &late, Utc::now())
                .0
                .result,
            LocalResult::WrongCode
        );
        // A challenge from before a restart is gone too.
        let ch = ask(&d, &st, "exit_kiosk", &mono("a", 2000));
        let right = code(&st, &[6u8; 32], "exit_kiosk", &ch);
        assert_eq!(
            unlock(
                &d,
                &st,
                30,
                "exit_kiosk",
                &ch,
                &right,
                1,
                &mono("b", 5),
                Utc::now()
            )
            .0
            .result,
            LocalResult::WrongCode
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_clock_changes_nothing() {
        let d = dir();
        let st = state(&[7u8; 32]);
        // The clock is years off when the challenge is made and the code typed: accepted.
        let wrong_clock = Utc::now() + Duration::days(3650);
        let ch = ask(&d, &st, "exit_kiosk", &mono("a", 50));
        let right = code(&st, &[7u8; 32], "exit_kiosk", &ch);
        let (r, _) = unlock(
            &d,
            &st,
            30,
            "exit_kiosk",
            &ch,
            &right,
            1,
            &mono("a", 60),
            wrong_clock,
        );
        assert_eq!(r.result, LocalResult::Unlocked);
        // The pause lasts 30 minutes of uptime whatever the clock does afterwards.
        let back = Utc::now() - Duration::days(3650);
        assert!(suspended_at(&d, &mono("a", 60 + 29 * 60), back).is_some());
        assert!(suspended_at(&d, &mono("a", 60 + 30 * 60), wrong_clock).is_none());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn restarts_never_shorten_a_lockout_or_lengthen_a_pause() {
        let d = dir();
        let st = state(&[8u8; 32]);
        let m = mono("a", 0);
        for _ in 0..5 {
            let ch = ask(&d, &st, "exit_kiosk", &m);
            unlock(
                &d,
                &st,
                30,
                "exit_kiosk",
                &ch,
                "00000000",
                1,
                &m,
                Utc::now(),
            );
        }
        // 20 seconds later the service saves what is left, then restarts.
        tick_at(&d, &mono("a", 20));
        let after = mono("b", 0);
        assert_eq!(load(&d).lock.unwrap().left(&after), 40);
        assert_eq!(
            challenge(&d, &st, "exit_kiosk", &[], &[], 1, &after).result,
            LocalResult::Locked
        );
        assert_eq!(
            challenge(&d, &st, "exit_kiosk", &[], &[], 1, &mono("b", 41)).result,
            LocalResult::Challenge
        );
        // A pause of 10 minutes; 4 minutes pass and are saved; after a restart 6 are left.
        pause_at(&d, 10, &mono("b", 100), Utc::now()).unwrap();
        tick_at(&d, &mono("b", 100 + 240));
        assert_eq!(load(&d).pause.unwrap().left(&mono("c", 0)), 360);
        // The new run counts from when it first looks (the service's first tick).
        assert!(!tick_at(&d, &mono("c", 0)));
        assert!(!tick_at(&d, &mono("c", 359)));
        assert!(tick_at(&d, &mono("c", 360)));
        assert!(load(&d).pause.is_none());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn older_wall_clock_files_are_converted() {
        let d = dir();
        let now = Utc::now();
        std::fs::write(
            path(&d),
            serde_json::to_vec(&serde_json::json!({
                "challenge": "12345678",
                "challenge_at": now,
                "failures": 6,
                "locked_until": now + Duration::days(400),
                "suspended_until": now + Duration::days(400),
            }))
            .unwrap(),
        )
        .unwrap();
        let s = load(&d);
        let m = Mono::now();
        assert!(s.challenge.is_none());
        assert!(s.lock.unwrap().left(&m) <= 3600);
        assert!(s.pause.unwrap().left(&m) <= 1440 * 60);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn breakglass_codes_work_once() {
        let d = dir();
        let st = state(&[9u8; 32]);
        let m = mono("a", 0);
        let c = mdm_core::unlock::breakglass_new();
        let hash = mdm_core::unlock::breakglass_hash(&st.device_id.to_string(), "unenroll", &c);
        arm(&d, "unenroll", hash, 3).unwrap();
        assert_eq!(armed(&d, "unenroll"), (Some(3), false));
        // A wrong code doesn't disarm the right one.
        assert_eq!(
            breakglass(
                &d,
                &st,
                30,
                "unenroll",
                "AAAAA-AAAAA-AAAAA-AAAAA",
                1,
                &m,
                Utc::now()
            )
            .0
            .result,
            LocalResult::WrongCode
        );
        assert_eq!(armed(&d, "unenroll"), (Some(3), false));
        // Not for another action.
        assert_eq!(
            breakglass(&d, &st, 30, "exit_kiosk", &c, 1, &m, Utc::now())
                .0
                .result,
            LocalResult::WrongCode
        );
        let shown = mdm_core::unlock::breakglass_display(&c).to_lowercase();
        let (r, g) = breakglass(&d, &st, 30, "unenroll", &shown, 1, &m, Utc::now());
        assert_eq!(r.result, LocalResult::Unlocked);
        assert_eq!(g, Some(Granted::Unenroll));
        assert_eq!(armed(&d, "unenroll"), (None, true));
        // Single use.
        assert_eq!(
            breakglass(&d, &st, 30, "unenroll", &c, 1, &m, Utc::now())
                .0
                .result,
            LocalResult::WrongCode
        );
        let ev: Vec<String> = load(&d)
            .events
            .iter()
            .map(|e| e.event_type.clone())
            .collect();
        assert!(ev.contains(&"offline_unlock.breakglass_used".to_string()));
        events_sent(&d, ev.len()).unwrap();
        assert!(load(&d).events.is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }
}
